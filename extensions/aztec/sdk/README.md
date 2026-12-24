# `@crisp-e3/aztec`

TypeScript client for CRISP rounds whose ballots are cast on Aztec (v6): the voter flow, the keeper operations and the L1 calls.
The contract is [`../contracts`](../contracts), the L1 program [`../l1`](../l1).

```ts
import { connectAztec, buildCast } from '@crisp-e3/aztec'
import { CrispAztec } from '@crisp-e3/aztec/passport'

const session = await connectAztec('http://localhost:8080') // a fresh account, fees paid by the SponsoredFPC
// Mainnet has no SponsoredFPC: pass `{ fpc: { address, getTicket } }` (a `CrispFpc`, and a function that asks the CRISP server for a ticket)
const crisp = await CrispAztec.connect(session, contractAddress)

await crisp.register({ e3Id, slot, proof: zkPassportResult }) // ZKPassport `compressed` result, bound to session.address
const census = await crisp.getCensus(e3Id) // rebuilt from MEMBER_REGISTERED logs
const cast = await buildCast({ serverUrl, program, l1ChainId, e3Id, slot, census, ballot: { vote, sign } /* … */ })
await crisp.cast(cast)
```

The package has two entries:

- `@crisp-e3/aztec` has the shared code and the clients of token-weighted (`CrispAztecVotes`), voter-list (`CrispAztecList`) and gated rounds (`CrispAztecGated`). It does not load ZKPassport.
- `@crisp-e3/aztec/passport` has the client of ZKPassport rounds: `CrispAztec`, `deployCrispAztec`, `nationalityCommitment` and the
  proof capsule helpers. It is the only entry that loads `@zkpassport/*`.

## Build and test

```bash
pnpm -C packages/crisp-sdk build
pnpm -C extensions/aztec/sdk build test
```

`@crisp-e3/sdk` resolves through its `dist`, so build it first. `src/bindings/CrispAztec.ts` is generated from the compiled
contract (`aztec compile` in `../contracts`): regenerate it with `pnpm codegen` (`pnpm codegen:votes`, `codegen:list` and `codegen:gated` for the other voting contracts and the gates) whenever the contract's ABI changes.
`tests/messages.test.ts` and `tests/l1Abi.test.ts` compare against the L1 package's message vectors and ABI; run
`pnpm -C extensions/aztec/l1 export:abi` after changing the program.

## Things that are not obvious

- **Two ids.** The contract and the L1↔L2 messages carry only the low 96 bits of the e3Id (`roundId`, `roundIdOf`); everything the
  SDK takes or returns is the full `e3Id` (`e3IdOf(interfold, roundId)` inverts it), as are the EIP-712 digests, the server and the
  scope string. `CrispAztec` reads the contract's `interfold` at `connect` and converts internally. The message encoders
  (`encodeRoundMessage`, `roundContent`, …) take `roundId`.
- **The circuit preset is the caller's job.** `buildCast` proves with whatever `setCircuits` registered; call
  `setCircuits(await loadCircuits())` from the `@crisp-e3/sdk/<preset>` subpath that matches the round first.
- **Ballots are proven by the two base circuits, not the fold.** `buildCast` asks `finishBallotBase` for the base proofs only.
  They are `noir-recursive-no-zk` proofs private to `cast` and must never be sent anywhere else (`buildCast` stages only the
  ciphertext with the server). The contract is deployed with the hashes of the two verification keys of the round's BFV
  preset (`encryptionVkHash`, `crispVkHash`); `pnpm base-vk-hashes <preset>` prints them (`getBaseVerificationKeys` after
  `setCircuits` gives the same), so a deployment serves one preset.
- **A session is disposable** (a random initializerless Schnorr account, nothing stored). A ZKPassport proof is bound to its
  address, so register and cast from the same session you proved for.
- **Sessions must prove client-side.** `connectAztec(url, { prove })` defaults to `true`. The embedded wallet's simulation skips
  the `verify_honk_proof` recursion, so unproven transactions are not checked against the ZKPassport or ballot proofs; a public
  network rejects them, a local network accepts them.
- **`CrispFpc` tickets.** `connectAztec(url, { fpc: { address, getTicket } })` pays through a `CrispFpc`; `getTicket(account)` returns a
  single-use ticket **for that account** and is called once per transaction: the payment method caches it for the simulation and the send
  (`CrispFpcFeePaymentMethod`), and `RoundClient` drops it after every send (`session.ticketSpent()`; a send spends the ticket even when the
  transaction reverts). Apps do not sign tickets, and neither does any tool of this repo on mainnet (the ticket key lives only on the CRISP server; `pnpm fpc` holds a testnet-only key): the CRISP server issues them against a credential (`requestFeeTicket(serverUrl, request)`:
  `{ kind: 'cast', e3Id, tag, account }` with the staging-pass tag of an accepted staging, or `{ kind: 'register', e3Id, proof, account }` with the
  ZKPassport proof the registration carries). Use a **fresh throwaway account for every sponsored transaction** (`connectAztec` without `account`):
  the ticket binds the account, and one account across transactions links them. `roundedExpiry(now, ttl)` is the 10-minute-rounded expiry the
  server uses; `getFeeTicketConfig(serverUrl)` reads which FPC, L1 chain and rollup the server issues for. A ticket is **signed with the gas limits** its transaction may declare
  (`maxL2Gas`, `maxDaGas`, sized by the issuer to the action; the policy's caps, `FPC_POLICY_CAPS`, are the ceiling), so the ticket is fetched before the transaction
  is built: send with `fee: await session.nextFee()` (what `RoundClient` does), which obtains the account's ticket, caches it for the simulation and the send, and
  returns the payment method with the ticket's limits and zero teardown limits (`gasSettingsForTicket(ticket)`). `session.fee` alone has no gas settings with
  a `CrispFpc`: the wallet would estimate limits the ticket forbids.
  `connectAztec(url, { feeFromAccount: true, account })`
  pays from the account's own Fee Juice instead (a keeper on mainnet). `feeJuiceBalance(session, address)` reads any address's balance.
- **The SponsoredFPC is not visible through `getContract`**, so the session does not check for it; a transaction fails if the
  network has none.
- **L1→L2 messages need a block.** `openRound` and `publishKey` wait until a block includes the Inbox message; an idle local
  network builds none, so send any transaction after the L1 call.
- **`getRootWitness` is empty until the epoch's proof is on L1.** Ask again later; the keeper does.
- **Staging needs a pass.** The server stages a ciphertext only against a staging pass (`buildStagingPass`; circuit
  `extensions/core/circuits/staging_pass`, see `../README.md`). `buildCast` makes it from its `staging: { signer, maxRequests,
  counter }`. `signer` is a `DigestSigner` of the voter's OWN registered slot key, for a vote and a mask alike (a mask's `slot` is the masked one).
  `maxRequests` is `getRemoteInputConfig().staging_max_requests`. `counter` is the next unused pass of that key in that round,
  `0 <= counter < maxRequests`: count every staging, vote or mask, per key and round on the client (a refused one still spends its
  counter). A pass takes about 6 s in Node and has its own bb.js instance: call `destroyStagingPassProver()` at shutdown, next to
  `destroyBBApi`. Never publish a signature made with a slot key outside the ballot proof. `server/tests/fixtures/staging_pass.json`
  is refreshed from the SDK test with `WRITE_STAGING_FIXTURE=1`.
- **The staging-pass key must be a fresh per-round key, never a wallet key.** A pass reveals a one-time tag of the slot's public key
  and a counter, and anyone who has seen any signature of that key over a known message (a transaction, a login, a ballot shown
  outside its proof) recovers the public key, enumerates its `staging_max_requests` tags for the round and so links every pass the
  key made or will make, and the same key in two rounds links them too. So the slot a voter registers, signs ballots with and stages
  with is a key made for that one round and used for nothing else: `generateRoundKey()` returns one (`privateKey`, the `slot` to
  register, `digestSigner` for `buildCast`'s `staging.signer`, `typedDataSigner` for `ballot.sign`). Keep it with the round's other
  client secrets and back it up with the staging counters. Never pass a wallet's signer as `staging.signer`; the SDK cannot tell a
  wallet key from a fresh one. (Votes rounds are different: their governance slot is public by nature, so their pass proves a
  secret derived from the wallet's `StagingKey` signature, not the key.)
- **The server attests the ciphertext.** `buildCast` stages it through `POST /voting/remote-input` and passes the server's 64-byte
  `r ‖ s` signature to the contract. The availability signer the contract trusts is fixed at deploy (`deployCrispAztec`,
  `signer_public_key` from `GET /voting/remote-input/config`); `buildCast` checks the signature before spending a transaction.
- **Registration picks its entry point by round**: `register` reads the round's rules and calls the matching `register*` (a 4 to 6
  subproof ZKPassport capsule).
- **A round's rules are one 7-field custom-params value.** `encodeCustomParams` / `decodeCustomParams` (with `RoundRules`) build and
  read what `Interfold.request` carries; `assertRules` rejects what L1 would. `nationalityCommitment(mode, countries)` (async, from `@crisp-e3/aztec/passport`) is
  the value a round with a nationality rule must carry (it sorts exclusion lists); `registrationSubproofs(rules)` is the ZKPassport
  proof's size (4 to 6).
- **Ballots and staging keys are signed as EIP-712 typed data.** `TypedDataSigner` is `(typedData) => Promise<Hex>` returning the
  65-byte signature, so `walletClient.signTypedData` (account bound) and a local `account.signTypedData` both work. `buildCast`'s
  `ballot.sign` and `CrispAztecVotes.stagingKey`'s `signer` are one. The ZKPassport staging pass (`buildStagingPass`) still signs the raw
  `stagingRequestDigest` (`DigestSigner`).

- **`CrispAztec.cast` takes a parent and a "last seen" guard, and the SDK builds both from the logs.** The tally counts an input only
  when its parent is the end of the slot's chain of *usable* entries (bytes that hash to the logged value and re-commit to the logged
  commitment); the contract cannot tell whether an entry is usable, so the sender names that parent, and the slot's literal latest
  input as the guard (`lastSeenPlusOne`), which reverts a lost race or an unchanged replay. `resolveSlotHead({ client, e3Id, slot,
  cache, serverUrl, availRpcUrl? })` returns `{ head, lastSeenPlusOne }` (`head` is undefined when the slot holds nothing usable:
  the next input names no parent); pass it whole as `buildCast`'s `slotState`. It reads the bytes of an entry only when that entry
  could become the head, from `cache` (`ciphertextStore({ get, set })`, filled with `cast.encryptedVote` after each send), the CRISP
  server by hash (`/availability/objects/{hash}`), the server's proven head, and Avail (the coordinates come from the server, the bytes
  from `availRpcUrl`), checking each against the logged hash. When none has them it throws `SlotHeadUnavailable` instead of guessing:
  it carries the first undecidable entry (`candidate`, with its on-chain commitment) and the head before it (`previous`), and
  exactly one of the two is the head. A vote can be built over a parent known only by its commitment (`slotState.head =
  { commitment, index }`: the circuit opens a parent's commitment for a mask only), so a voter hedges with a vote over each and
  re-reads the guard (`slotLastSeen`) between them; a mask needs the bytes. After a send, `confirmSelection(inputs, cast)` says
  whether the input is committed and whether the tally selects it. Without a `slotState`, `buildCast` falls back to the server's proven
  head, which lags an epoch (~1-2 h) and cannot feed `CrispAztec.cast` (no guard); `CrispAztecVotes` keeps that path.
- **`buildCast` authenticates the committee key first.** `committeeKeyCommitment` (`CrispAztec.getCommitteeKey(e3Id)`, itself the
  commitment L1 announced) is compared with the commitment the ballot was proven under before the ciphertext is staged with the
  server; a server serving another key gets nothing.

## Voter-list rounds (`CRISPAztecListProgram`)

```ts
import { CrispAztecList, buildCast, censusFromList, LIST_CREDITS } from '@crisp-e3/aztec'

const list = await CrispAztecList.connect(session, contractAddress)
const census = censusFromList(addresses) // the published list, in its order
if (census.root !== (await list.getCensusRoot(e3Id))) throw new Error('not the list of this round')
```

Then `buildCast` as for any round, with `credits: LIST_CREDITS`, the wallet's address as `slot`, and the wallet's `signTypedData` twice: as
`ballot.sign` and in `staging: { signer: { signTypedData }, credits, maxRequests, counter }`. A mask leaves `ballot` out and names another
listed address as `slot`; the wallet still signs its staging pass, and `staging.credits`, which a mask must name, are its own.
The server can tell which address signed a pass (`../README.md`).

A list can give its addresses different numbers of votes: publish them with the list, build the census with `censusFromList(addresses, votes)`,
and pass the votes of `slot` as `credits`, for a vote and for a mask, and those of the wallet that signs as `staging.credits`.

## Gated rounds (`CRISPAztecGatedProgram`)

```ts
import { CrispAztecGated, decodeGatedParams, listGatePass } from '@crisp-e3/aztec'
import { idGatePass, idGateRules, idGateSettings } from '@crisp-e3/aztec/passport'

const { gates } = decodeGatedParams(e3.customParams) // the round's gates, in the order the passes are given in
const gated = await CrispAztecGated.connect(session, contractAddress)
await gated.register({
  e3Id,
  slot,
  gates,
  passes: [idGatePass(proof), listGatePass({ census, voter, signer })],
})
```

A voter registers once, passing every gate, and then casts with the voting key `slot` as in a
ZKPassport round. The proof for the ID gate is a `compressed` ZKPassport result for the round's
scope (`scopeOf` of the L1 program), bound to `session.address`, and made for the circuits version
and validity period of `idGateSettings`. `idGate` and `listGate` make the gates of a round request;
`idGateRules` refuses announced rules that the round does not check. For a gate of your own,
implement `GatePass`: see "Writing a gate" in `../contracts/README.md`.

## Votes rounds (token-weighted, `CRISPAztecVotesProgram`)

A votes round has no registration. The weight of a slot is `getPastVotes(slot, snapshot) / divisor`. The permissionless L1 `enroll`
sends it to Aztec, and `CrispAztecVotes.enroll` records it. Enrollment is **lazy**: a ballot needs **your own slot** (the staging
pass proves it) and, for a mask, **the target slot**.

```ts
import { CrispAztecVotes, buildCast, ensureEnrolled } from '@crisp-e3/aztec'

const votes = await CrispAztecVotes.connect(session, contractAddress)
// Returns the census. The server relays L1 `enroll` for the slots that are missing.
const census = await ensureEnrolled({ votes, l1, program, e3Id, serverUrl, slots: [own, target] })
// `storage` = { get, set } over localStorage, a file, … It keeps the staging secret between sessions.
const { secret, stagingTree } = await votes.stagingKey({ e3Id, slot: own, signer: sign, program, l1ChainId, storage })
const cast = await buildCast({
  serverUrl, program, l1ChainId, e3Id, slot: own, census, ballot: { vote, sign },
  credits, // the slot's weight: `weightOf(e3Id, slot)` of the L1 program
  staging: { secret, stagingTree, maxRequests, counter } /* … */,
})
await votes.cast(cast) // the next `counter` is `cast.stagingCounter + 1`
```

- **Staging passes of a votes round prove a secret, not a key.** A governance slot's public key is public, so the ZKPassport pass's
  key-based tag would link requests to slots. The slot's wallet signs `StagingKey(uint256 e3Id)`. The secret is
  `stagingSecret(signature)` (exactly `bind_staging_key`'s), and only `stagingCommitment(secret, roundId)` is published.
  `buildVotesStagingPass` proves `extensions/core/circuits/staging_pass_votes` against the staging tree (the STAGING_KEY_BOUND logs,
  tag 6). A mask is staged with the masker's own secret.
- **`stagingKey` signs and binds only when it must.** It uses the stored secret when the commitment of that secret is bound. A slot
  can bind 3 secrets per round. A deterministic signer derives the same secret again. Other signers need the stored secret.
- **`buildCast` finds the next unused pass.** When the server already holds the tag of a pass, `buildCast` proves the next pass and
  does not prove the ballot again. When the server has not read a new staging key yet, `buildCast` sends the same pass again for up
  to 3 minutes (`onStagingWait`). Call `destroyVotesStagingPassProver()` at shutdown, like `destroyStagingPassProver()`.
- **`ensureEnrolled` also consumes the ENROLL messages.** It sends Aztec `enroll` for each message that is not consumed, until each
  slot is in the census. A keeper can send it first.
- `getVotesRound` and `getEnrolledMessages` (the `Enrolled` events with the Inbox message each sent) are the L1 side.
  `encodeVotesRoundMessage` mirrors the ROUND message of `CRISPAztecVotesProgram`.
