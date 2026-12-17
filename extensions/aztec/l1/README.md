# CRISP on Aztec: L1 program

`CRISPAztecProgram` is the Interfold E3 program for rounds whose ballots are cast on Aztec (`../contracts`). It is
`CRISPRemoteProgram` (see [`../../core`](../../core/README.md)) plus the Aztec Inbox/Outbox transport. The poll creator makes one
L1 transaction (`Interfold.request`); everything else is a permissionless call that a keeper makes.

```
Interfold.request ─ validate ──ROUND──▶ Inbox ─▶ crisp_aztec.open_round (L2)
Interfold key published ─ publishCommitteeKey ──KEY──▶ Inbox ─▶ crisp_aztec.publish_key
                              ballots and registrations on L2 (SponsoredFPC pays)
crisp_aztec.close_round ──ROOT──▶ Outbox ─ submitInputRoot ─▶ finalizeInputs (every leaf, Avail) ─▶ verify(root)
```

## Things that are not obvious

- **Deployment order is circular.** `crisp_aztec` takes this program's address as an immutable, and this program takes the L2
  address afterwards through `setL2Program` (owner, once). `validate` reverts with `L2ProgramNotSet` until then.
- **L1 → L2 messages carry a constant secret hash** (the hash of secret `0`, pinned in `SECRET_HASH`): the L2 consumes them in a
  public function anyone may call, and the sender (this program) authenticates them. Recompute it with aztec.js 6.0.0:

  ```js
  import { Fr } from '@aztec-labs/aztec.js/fields'
  import { computeSecretHash } from '@aztec-labs/aztec.js/crypto'
  console.log((await computeSecretHash(Fr.ZERO)).toString()) // 0x1f8eff65…d2250
  ```

- **Message contents** are `sha256ToField(abi.encode(...))` (first 31 bytes of the sha256); word 2 is the `roundId`.
  `tests/fixtures/message-vectors.json` holds the bytes and contents the L2 contract and the SDK assert against
  (`node scripts/generate-message-vectors.mjs` regenerates it). The scope a ZKPassport proof binds to is
  `crisp-aztec:<chainId>:<lowercase program address>:<e3Id>`, hashed as `uint256(sha256(scope)) >> 8` (`scopeOf`, `scopeHashOf`).
- **`submitInputRoot` takes an Outbox witness** (`epoch`, `numCheckpointsInEpoch`, `leafIndex`, `path`), the values
  `getL2ToL1MembershipWitness` returns for the `close_round` transaction. The Outbox only lets the message's recipient consume it
  and pins its sender to `l2Program`.
- **`publishCommitteeKey` and the ROOT are only accepted while the E3 is in `KeyPublished`.**
- **Census and input limits.** `censusLimitOf(e3Id)` (sent to the L2 in ROUND) is `min(65536, (t - 1) / credits)`: it caps
  registrations, so one selected input per slot cannot push an option total to `t`. Inputs (votes, updates, masks) are bounded only
  by the 65,536-leaf tree (L2 gas), which is also L1's `inputLimit`. `credits` must be at least 1. `minAge` is at most 99.
- **Mock documents.** `allowMockDocuments` (immutable) refuses a request whose `customParams` accept ZKPassport mock documents
  (anyone can mint those). Sepolia: true; the constructor refuses true on chain id 1. The L2 `CrispAztec` has the same switch.
- **One parameter set.** `expectedParamsHash` (immutable) is `keccak256(e3ProgramParams)` of the one BFV set the L2's pinned
  verification keys serve; `validate` reverts `UnexpectedParamsHash` for any other. The deploy script reads it from Interfold's
  `paramSetRegistry(CRISP_E3_PARAM_SET)`.
- **`minVotingDuration`**: zero (local network) skips the key-deadline and one-hour checks; otherwise at least one hour. An empty
  input window is always refused.
- **Compute window.** `validate` requires `computeWindow >= remoteFinalityWindow + outputPipelineBudget`. `remoteFinalityWindow` is
  the tail between the end of voting and a deliverable root (Aztec must close the round and an epoch proof containing it must
  reach the Outbox); `outputPipelineBudget` is what the compute side needs after the root is on L1 (re-ingest, FHE sum, OpenVM
  proof, DA attestation, `publishCiphertextOutput`). Deploy defaults: 10800 s and 3600 s on Sepolia, 0 locally
  (`CRISP_REMOTE_FINALITY_WINDOW`, `CRISP_OUTPUT_PIPELINE_BUDGET`).
- **On chain id 1** the constructor refuses a zero `minVotingDuration`, `remoteFinalityWindow` or `outputPipelineBudget`, and
  `allowMockDocuments`.
- **Ownership** is `Ownable2Step`. The owner's only powers are `bindInterfold` and `setL2Program`, once each; the mainnet deploy
  renounces after both. `l2Program` cannot be verified on-chain: recompute the Aztec address as described in
  [`../contracts/README.md`](../contracts/README.md#order-and-recomputing-the-address) before calling `setL2Program`. Neither contract is
  upgradeable, and an upgrade of the Interfold proxy is outside CRISP's control.
- **Every input must be proven available on Avail before `verify` accepts the round**
  (`InputAvailabilityPending(e3Id, missing)` until `pendingInputCount(e3Id)` is zero).
  `finalizeInputs(e3Id, startIndex, entries, upperPath)` is permissionless: each entry is a leaf
  preimage (`ctHash`, `commitment`, `slotAddress`, `parentIndexPlusOne`) with the Avail receipt for
  `ctHash`. The contract checks the receipt with `dataAvailabilityVerifier`
  (`receipt.contentHash == ctHash`), rebuilds the leaf as `inputLeaf` (the Noir `input_leaf`),
  hashes an aligned chunk of `k = nextPow2(entries.length)` leaves to a subtree root with the linked
  `PoseidonT3`, and climbs `upperPath` (`max(ceil(log2 numInputs), 1) - log2 k` siblings, leaf side
  first) to the root the L2 delivered. Rules that trip a finalizer: `startIndex` is a multiple of
  `k`; a length that is not a power of two is only accepted at the end of the tree (the missing
  leaves are zero); at most 256 entries (`MAX_FINALIZE_CHUNK`, one bitmap word; about 44k gas per
  input at 128 with a 16-level path, so 256 nearly fills a transaction); the round is `KeyPublished`
  with its root delivered.
  - **Idempotent per leaf.** State is a per-input bitmap (`isInputFinalized`,
    `finalizedBitmapWord`), never per chunk, so the same leaf finalized in chunks of different sizes
    counts once. An already-finalized input skips the receipt check and the
    `InputPublished(e3Id, index, ctHash, blockNumber, leafIndex)` event but its entry is still
    needed for the subtree hash; an entry with an empty `availabilityProof` supplies its leaf the
    same way and is not finalized. One transaction shape therefore covers any subset of an aligned
    range, and a front-run of one input cannot make a chunk revert. A call that finalizes nothing
    new returns without checking the path.
  - **Receipts are poster-agnostic.** Whoever posted the bytes to Avail, anyone may finalize them:
    the receipt binds `keccak256(ciphertext)` only, and the leaf binds that hash to the
    Aztec-delivered root.
  - **Deploy needs the Poseidon library linked**
    (`npm/poseidon-solidity@0.0.5/PoseidonT3.sol:PoseidonT3`, the one `CRISPProgram` links;
    `POSEIDON_T3` in the deploy script).
  - The round's compute proof is unchanged; this gate only refuses to tally what was never provably
    published.
- The ABIs the SDK, keeper and server read are tracked at `abi/CRISPAztecProgram.json` and `abi/CRISPAztecVotesProgram.json`; regenerate them with `pnpm export:abi` after
  any contract change (a test fails on drift).

## Token-weighted votes: `CRISPAztecVotesProgram`

Both programs extend `CRISPAztecTransport` (Inbox/Outbox bridge, `setL2Program`, `submitInputRoot`). `CRISPAztecVotesProgram`
runs the Interfold governance's token-weighted rounds against `crisp_aztec_votes`:

- `customParams` are `CRISPProgram`'s seven fields; only `creditMode` CUSTOM (1), `credits` 0 and `censusMode` ONCHAIN (2) are
  accepted. Snapshot, divisor and floor rule are those of `CRISPProgram`; `weightOf(e3Id, slot)` is `getPastVotes / divisor`, zero
  below the floor.
- Messages: ROUND `abi.encode(1, roundId, numOptions, inputStart, inputEnd, inputLimit)`;
  ENROLL `abi.encode(4, roundId, uint256(uint160(slot)), weight)`; KEY and ROOT as in `CRISPRemoteMessages`.
- `enroll(e3Id, slots)` is permissionless: it reads each slot's weight from the token itself, skips enrolled and below-floor slots,
  sends ENROLL and emits `Enrolled(e3Id, slot, weight, leaf)`, where `leaf` is the Inbox leaf the Aztec `enroll` consumes. It
  reverts for an unknown E3 and once the input window ended.

Deploy it with `CRISP_AZTEC_KIND=votes pnpm deploy:localhost` (or `deploy:sepolia`); the deployment is recorded as
`CRISPAztecVotesProgram`. Keep `CRISP_AZTEC_KIND=votes` on the second run, the one with `CRISP_AZTEC_L2_ADDRESS`. Without it the
script sets that address on `CRISPAztecProgram`, and `setL2Program` works only once.

## Commands

```bash
pnpm test               # unit tests: real Aztec Inbox and Outbox bytecode (v6.0.0) + test doubles for Interfold/OpenVM/DA
pnpm check:network      # needs `aztec start --local-network`: sends ROUND and KEY through the live Inbox
pnpm deploy:localhost   # CRISPAztecProgram (CRISP_AZTEC_KIND=votes: CRISPAztecVotesProgram) next to the Interfold + CRISP stack already on the local anvil
pnpm deploy:sepolia     # Aztec testnet bridge, Interfold + CRISP from packages/crisp-contracts/deployed_contracts.json
pnpm deploy:mainnet     # needs explicit verifier addresses and pins; never selects addresses from the CRISP deploy record or falls back to a mock (see the header of deploy/deploy.ts)
```

### Deploy

`deploy/deploy.ts` reads the Interfold, OpenVM receipt verifier and data-availability verifier recorded by the CRISP deploy
(`pnpm deploy:contracts` in `packages/crisp-contracts`, run it first) in `packages/crisp-contracts/deployed_contracts.json`,
deploys the program, registers it with Interfold and binds it. See the header of the script for the environment variables. Local
flow:

```bash
pnpm deploy:localhost                              # prints CRISP_AZTEC_L1_PROGRAM
# deploy crisp_aztec with that L1 address, then:
CRISP_AZTEC_L2_ADDRESS=0x… pnpm deploy:localhost   # reuses the program, sets l2Program
```

The local Inbox, Outbox and rollup version are read from the Aztec node (`AZTEC_NODE_URL`, default `http://localhost:8080`). Sepolia
uses the Aztec testnet bridge (Inbox `0x7cdC32Dd7d008870A95f1837Ffd7229ef676EF8A`, Outbox
`0xA5A0f7a7BDAf280964a1922A68C83462E5F6E15b`, rollup version `679261766`); the constructor refuses them unless both report that
version.

On Sepolia, `SEPOLIA_GAS_PRICE` (wei) sets a fixed gas price for every transaction of the deploy. Without it ethers adds a 1 gwei
tip, which can cost far more than Sepolia's base fee justifies.

Governance-owned Interfold deployments need their owner to call `registerE3Program(program)` and then the program owner
`bindInterfold(interfold)`; the script prints that. Do not commit the `localhost` entry of `deployed_contracts.json`.

`--network mainnet` (`MAINNET_RPC_URL`) needs `INTERFOLD_ADDRESS`, `OPENVM_RECEIPT_VERIFIER`, `OPENVM_IMAGE_ID`,
`DATA_AVAILABILITY_VERIFIER`, `AZTEC_INBOX`, `AZTEC_OUTBOX`, `AZTEC_ROLLUP_VERSION`, `CRISP_E3_PARAM_SET`, `MIN_VOTING_DURATION`,
`CRISP_REMOTE_FINALITY_WINDOW`, `CRISP_OUTPUT_PIPELINE_BUDGET` and `CRISP_INITIAL_OWNER`; it refuses a verifier that has no code,
is a recorded mock, or whose `imageId()` is not `OPENVM_IMAGE_ID`, and always deploys with mock documents off. Run the checklist in
[`../contracts/README.md`](../contracts/README.md#mainnet-checklist) first.

After the L2 `CrispAztec` is deployed and bound, follow [After deploying](../contracts/README.md#after-deploying-testnet-and-mainnet):
swap the artifact vendored by crisp-signal and crisp-mobile, check the SDK against the ABI, and smoke-test one registration and one
vote through the website before announcing.

A rerun reuses the program recorded in `deployed_contracts.json` only if its on-chain constructor immutables (verifiers, image id,
timing, bridge, mock flag, parameter hash) and bound Interfold match what the run requests; otherwise it fails listing the
differences, and `REDEPLOY=true` deploys a new program. The `CRISPAztecProgram` recorded for Sepolia is the audited one (mock documents
on, parameter set 4); `CRISPAztecVotesProgram` there still predates the audit fixes (no `outputPipelineBudget`, `allowMockDocuments` or
`expectedParamsHash` getters). The testnet pair is `CRISPAztecProgram` `0x512499F3e42174771b3De2a0dE73549c854F1400` with `CrispAztec`
`0x2ce63b8420957081819abd11084d3e6a7be6bed0990dd22e939e4b4f0fcba05b` (ZKPassport domain `poll-testnet.theinterfold.com`, insecure-64 keys,
mock documents allowed); `poll.theinterfold.com` is reserved for mainnet. On mainnet the deployer must not be the public Hardhat test account.
