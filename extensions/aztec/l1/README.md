# CRISP on Aztec: L1 program

`CRISPAztecProgram` is the Interfold E3 program for rounds whose ballots are cast on Aztec
(`../contracts`). It is `CRISPRemoteProgram` (see [`../../core`](../../core/README.md)) plus the
Aztec Inbox/Outbox transport. The poll creator makes one L1 transaction (`Interfold.request`);
everything else is a permissionless call that a keeper makes.

```
Interfold.request ─ validate ──ROUND──▶ Inbox ─▶ crisp_aztec.open_round (L2)
Interfold key published ─ publishCommitteeKey ──KEY──▶ Inbox ─▶ crisp_aztec.publish_key
                              ballots and registrations on L2 (SponsoredFPC pays)
crisp_aztec.close_round ──ROOT──▶ Outbox ─ submitInputRoot ─▶ verify(root)
```

## Things that are not obvious

- **Deployment order is circular.** `crisp_aztec` takes this program's address as an immutable, and
  this program takes the L2 address afterwards through `setL2Program` (owner, once). `validate`
  reverts with `L2ProgramNotSet` until then.
- **L1 → L2 messages carry a constant secret hash** (the hash of secret `0`, pinned in
  `SECRET_HASH`): the L2 consumes them in a public function anyone may call, and the sender (this
  program) authenticates them. Recompute it with aztec.js 6.0.0:

  ```js
  import { Fr } from '@aztec-labs/aztec.js/fields'
  import { computeSecretHash } from '@aztec-labs/aztec.js/crypto'
  console.log((await computeSecretHash(Fr.ZERO)).toString()) // 0x1f8eff65…d2250
  ```

- **Message contents** are `sha256ToField(abi.encode(...))` (first 31 bytes of the sha256); word 2
  is the `roundId`. `tests/fixtures/message-vectors.json` holds the bytes and contents the L2
  contract and the SDK assert against (`node scripts/generate-message-vectors.mjs` regenerates it).
  The scope a ZKPassport proof binds to is
  `crisp-aztec:<chainId>:<lowercase program address>:<e3Id>`, hashed as
  `uint256(sha256(scope)) >> 8` (`scopeOf`, `scopeHashOf`).
- **`submitInputRoot` takes an Outbox witness** (`epoch`, `numCheckpointsInEpoch`, `leafIndex`,
  `path`), the values `getL2ToL1MembershipWitness` returns for the `close_round` transaction. The
  Outbox only lets the message's recipient consume it and pins its sender to `l2Program`.
- **`publishCommitteeKey` and the ROOT are only accepted while the E3 is in `KeyPublished`.**
- **Census and input limits.** `censusLimitOf(e3Id)` (sent to the L2 in ROUND) is
  `min(65536, (t - 1) / credits)`: it caps registrations, so one selected input per slot cannot push
  an option total to `t`. Inputs (votes, updates, masks) are bounded only by the 65,536-leaf tree
  (L2 gas), which is also L1's `inputLimit`. `credits` must be at least 1. `minAge` is at most 99.
- **Mock documents.** `allowMockDocuments` (immutable) refuses a request whose `customParams` accept
  ZKPassport mock documents (anyone can mint those). Sepolia: true; the constructor refuses true on
  chain id 1. The L2 `CrispAztec` has the same switch.
- **One parameter set.** `expectedParamsHash` (immutable) is `keccak256(e3ProgramParams)` of the one
  BFV set the L2's pinned verification keys serve; `validate` reverts `UnexpectedParamsHash` for any
  other. The deploy script reads it from Interfold's `paramSetRegistry(CRISP_E3_PARAM_SET)`.
- **`minVotingDuration`**: zero (local network) skips the key-deadline and one-hour checks;
  otherwise at least one hour. An empty input window is always refused.
- **Compute window.** `validate` requires
  `computeWindow >= remoteFinalityWindow + outputPipelineBudget`. `remoteFinalityWindow` is the tail
  between the end of voting and a deliverable root (Aztec must close the round and an epoch proof
  containing it must reach the Outbox); `outputPipelineBudget` is what the compute side needs after
  the root is on L1 (re-ingest, FHE sum, OpenVM proof, DA attestation, `publishCiphertextOutput`).
  Deploy defaults: 10800 s and 86400 s on Sepolia, 0 locally (`CRISP_REMOTE_FINALITY_WINDOW`,
  `CRISP_OUTPUT_PIPELINE_BUDGET`). The availability inputs are `OPENVM_AVAIL_RECEIPT_VERIFIER`,
  `AVAIL_BRIDGE` and `AVAIL_VECTORX` (required on Sepolia and mainnet; the local deploy records
  stand-in contracts that accept only what a test configures, so a local round with inputs needs a
  server that appends the cover). `deploy/mainnet-inputs.json` pins the bridge and VectorX; the
  availability image id is pinned, and the receipt verifier address stays empty until
  `pnpm deploy:avail-verifier` has deployed it; mainnet refuses while it is. The availability and
  Aztec constructor inputs are one struct each (`AvailConfig`, `AztecBridgeConfig`); their fields
  keep the getter names, and `deploy/constructor-args.ts` flattens them.
- **Availability cover.** For a round with `numInputs > 0`, `verify` also checks a second OpenVM
  receipt (the availability guest, image `availImageId`, verifier `availReceiptVerifier`) proving
  every leaf of the delivered root has its ciphertext hash under a VectorX data-root commitment. The
  cover is appended to the compute proof: the canonical ABI tuple
  `(bytes seal, bytes32 paramsHash, bytes32 inputRoot)` (the `bytes` at offset `0x60`, anything else
  reverts `NonCanonicalProof`) followed by
  `abi.encode(bytes sealB, (bytes32 rangeHash, bytes32 commitment)[] ranges)`. Interfold's verifier
  reads only the leading tuple, so the same bytes serve `publishCiphertext`; a proof without the
  tail reverts `CoverMissing`. Ranges are strictly ascending by commitment, 1 to 1,024 of them
  (`MAX_RANGES`), each checked as `vectorx.dataRootCommitments(rangeHash) == commitment`; the
  journal (nine words, `AvailCover.journal`) is rebuilt from chain state and the ranges, so a
  receipt cannot be reused for another chain, program, round, root, count or range set.
  `availBridge.vectorx()` is re-read on every call: a bridge that moves to another VectorX fails
  closed (`BridgeVectorXChanged`). A round with no inputs needs no cover. The constructor refuses an
  availability guest that is the compute guest (same image id or verifier). Gas of the cover checks
  (excluding the Halo2 verification, about 315k): see the PR description.
- **On chain id 1** the constructor refuses a zero `minVotingDuration`, `remoteFinalityWindow` or
  `outputPipelineBudget`, and `allowMockDocuments`.
- **Ownership** is `Ownable2Step`. The owner's only powers are `bindInterfold` and `setL2Program`,
  once each; the mainnet sequence renounces after both. `l2Program` cannot be verified on-chain:
  recompute the Aztec address as described in
  [`../contracts/README.md`](../contracts/README.md#order-and-recomputing-the-address) before
  calling `setL2Program`. Neither contract is upgradeable, and an upgrade of the Interfold proxy is
  outside CRISP's control.
- The ABIs the SDK, keeper and server read are tracked at `abi/CRISPAztecProgram.json` and
  `abi/CRISPAztecVotesProgram.json`; regenerate them with `pnpm export:abi` after any contract
  change (a test fails on drift).

## Token-weighted votes: `CRISPAztecVotesProgram`

Both programs extend `CRISPAztecTransport` (Inbox/Outbox bridge, `setL2Program`, `submitInputRoot`).
`CRISPAztecVotesProgram` runs the Interfold governance's token-weighted rounds against
`crisp_aztec_votes`:

- `customParams` are `CRISPProgram`'s seven fields; only `creditMode` CUSTOM (1), `credits` 0 and
  `censusMode` ONCHAIN (2) are accepted. Snapshot, divisor and floor rule are those of
  `CRISPProgram`; `weightOf(e3Id, slot)` is `getPastVotes / divisor`, zero below the floor.
- Messages: ROUND `abi.encode(1, roundId, numOptions, inputStart, inputEnd, inputLimit)`; ENROLL
  `abi.encode(4, roundId, uint256(uint160(slot)), weight)`; KEY and ROOT as in
  `CRISPRemoteMessages`.
- `enroll(e3Id, slots)` is permissionless: it reads each slot's weight from the token itself, skips
  enrolled and below-floor slots, sends ENROLL and emits `Enrolled(e3Id, slot, weight, leaf)`, where
  `leaf` is the Inbox leaf the Aztec `enroll` consumes. It reverts for an unknown E3 and once the
  input window ended.

Deploy it with `CRISP_AZTEC_KIND=votes pnpm deploy:localhost` (or `deploy:sepolia`); the deployment
is recorded as `CRISPAztecVotesProgram`. Keep `CRISP_AZTEC_KIND=votes` on the second run, the one
with `CRISP_AZTEC_L2_ADDRESS`. Without it the script sets that address on `CRISPAztecProgram`, and
`setL2Program` works only once.

## Commands

```bash
pnpm test               # unit tests: real Aztec Inbox and Outbox bytecode (v6.0.0) + test doubles for Interfold/OpenVM/DA
pnpm check:network      # needs `aztec start --local-network`: sends ROUND and KEY through the live Inbox
pnpm deploy:localhost   # CRISPAztecProgram (CRISP_AZTEC_KIND=votes: CRISPAztecVotesProgram, list: CRISPAztecListProgram, gated: CRISPAztecGatedProgram) next to the Interfold + CRISP stack already on the local anvil
pnpm deploy:sepolia     # Aztec testnet bridge, Interfold + CRISP from packages/crisp-contracts/deployed_contracts.json
pnpm deploy:avail-verifier  # guest B's receipt verifier; dry run unless CRISP_SEND=true; see "Mainnet deployment" below
pnpm deploy:mainnet     # dry run unless CRISP_SEND=true; see "Mainnet deployment" below
pnpm verify:etherscan   # Etherscan source verification of the recorded mainnet contracts
pnpm test:fork          # needs MAINNET_FORK_RPC_URL and anvil: rehearses the mainnet sequence on a fork
pnpm typecheck
```

### Deploy

`deploy/deploy.ts` reads the Interfold, OpenVM receipt verifier and data-availability verifier
recorded by the CRISP deploy (`pnpm deploy:contracts` in `packages/crisp-contracts`, run it first)
in `packages/crisp-contracts/deployed_contracts.json`, deploys the program, registers it with
Interfold and binds it. See the header of the script for the environment variables. Local flow:

```bash
pnpm deploy:localhost                              # prints CRISP_AZTEC_L1_PROGRAM
# deploy crisp_aztec with that L1 address, then:
CRISP_AZTEC_L2_ADDRESS=0x… pnpm deploy:localhost   # reuses the program, sets l2Program
```

The local Inbox, Outbox and rollup version are read from the Aztec node (`AZTEC_NODE_URL`, default
`http://localhost:8080`). Sepolia uses the Aztec testnet bridge (Inbox
`0x7cdC32Dd7d008870A95f1837Ffd7229ef676EF8A`, Outbox `0xA5A0f7a7BDAf280964a1922A68C83462E5F6E15b`,
rollup version `679261766`); the constructor refuses them unless both report that version.

On Sepolia, `SEPOLIA_GAS_PRICE` (wei) sets a fixed gas price for every transaction of the deploy.
Without it ethers adds a 1 gwei tip, which can cost far more than Sepolia's base fee justifies.

Governance-owned Interfold deployments (Sepolia) need their owner to call
`registerE3Program(program)` and then the program owner `bindInterfold(interfold)`; the script
prints that. Do not commit the `localhost` entry of `deployed_contracts.json`.

A rerun reuses the program recorded in `deployed_contracts.json` only if its on-chain constructor
immutables (verifiers, image id, timing, bridge, mock flag, parameter hash) and bound Interfold
match what the run requests; otherwise it fails listing the differences, and `REDEPLOY=true` deploys
a new program. The `CRISPAztecProgram` recorded for Sepolia is the audited one (mock documents on,
parameter set 4); `CRISPAztecVotesProgram` there still predates the audit fixes (no
`outputPipelineBudget`, `allowMockDocuments` or `expectedParamsHash` getters). The testnet pair is
`CRISPAztecProgram` `0x512499F3e42174771b3De2a0dE73549c854F1400` with `CrispAztec`
`0x2ce63b8420957081819abd11084d3e6a7be6bed0990dd22e939e4b4f0fcba05b` (ZKPassport domain
`poll-testnet.theinterfold.com`, insecure-64 keys, mock documents allowed); `poll.theinterfold.com`
is reserved for mainnet. On mainnet the deployer must not be the public Hardhat test account.

After the L2 `CrispAztec` is deployed and bound, follow
[After deploying](../contracts/README.md#after-deploying-testnet-and-mainnet): swap the artifact
vendored by crisp-signal and crisp-mobile, check the SDK against the ABI, and smoke-test one
registration and one vote through the website before announcing.

## Mainnet deployment

Only `CRISPAztecProgram` goes to mainnet (`CRISP_AZTEC_KIND=votes` is refused). The CRISP team owns
the program until it is wired; the DAO only executes `Interfold.registerE3Program`. Every command
below is a dry run until `CRISP_SEND=true` **and** `CRISP_CONFIRM_CHAIN_ID=1` are set, and every
sending command is signed by `PRIVATE_KEY` or `MNEMONIC` (never the public Hardhat account) of the
program owner, `CRISP_INITIAL_OWNER`. Run the
[mainnet checklist](../contracts/README.md#mainnet-checklist) first.

Only step 3 needs the reviewed inputs in the shell: load them with
`set -a; eval "$(jq -r 'to_entries[] | "\(.key)=\(.value)"' deploy/mainnet-inputs.json)"; set +a`,
**after the step-2 pin** (a shell loaded earlier still holds the empty verifier address). Every L1
step needs `MAINNET_RPC_URL` and the signer (`PRIVATE_KEY` or `MNEMONIC`), step 3 also
`CRISP_INITIAL_OWNER`. The other steps read the file themselves. A value that differs from the file
is refused on mainnet: change the file in a reviewed commit instead.

1. **Deploy the availability guest's receipt verifier** (`pnpm deploy:avail-verifier`). The receipt
   identity is bound inside `OpenVmReceiptVerifier` (`imageId` = hash of the Halo2 verifier and both
   commitments), so the compute guest's live verifier `0xaf28…A330` cannot serve guest B: this
   deploys one from `openvm-images.json` (`guests["guest-avail"]`, image id `0x52ea…3705`) on the
   same Halo2 verifier. It checks that the Halo2 verifier has the recorded code and is the one the
   live verifier wraps, that guest B shares the compute guest's VM commitment, that the derived
   image id equals the file's and `OPENVM_AVAIL_IMAGE_ID`, and that the compiled constructor, run in
   an `eth_call` with the compute guest's pins, returns the live verifier's runtime code byte for
   byte. After the send it reads all four immutables back, requires the deployed code to equal the
   constructor's output for guest B's pins byte for byte (every offset of every immutable: getters
   alone prove nothing, and blanking the immutables hides a changed `verify`), and records the
   deployment.
2. **Pin it**: set `OPENVM_AVAIL_RECEIPT_VERIFIER` in `deploy/mainnet-inputs.json` to the printed
   address in a reviewed commit. `deploy.ts` refuses chain id 1 while it is empty, and from then on
   requires the pinned address to hold exactly that code.
3. **Deploy the program** (`pnpm deploy:mainnet`). Before sending it cross-checks the Interfold and
   its owner, the Inbox, Outbox and version against the Aztec registry's canonical rollup, both
   receipt verifiers and image ids against `openvm-images.json` and each other (same Halo2 verifier
   and VM commitment, different guests), both verifiers' code byte for byte, the protocol ciphertext
   verifier the Interfold has for `fhe.rs:BFV` (it must check the compute receipt verifier and image
   id: the program's `validate` refuses a round otherwise), the data-availability verifier, the
   Avail bridge and VectorX against the reviewed pins, and the live `CRISPProgram` as a reference;
   it prints the constructor arguments in force before the gas estimate. It only deploys: it never
   registers, binds or renounces. Commit the `mainnet` entries of `deployed_contracts.json`.
4. **Deploy `crisp_aztec` on Aztec mainnet** with the L1 address, then recompute its address from
   the class id and constructor arguments
   ([order and recomputing the address](../contracts/README.md#order-and-recomputing-the-address)):
   `pnpm deploy:aztec-mainnet` in `extensions/aztec/e2e`.
5. **Set the L2 address**, once and unchangeable (`CRISP_AZTEC_L2_ADDRESS=0x… pnpm wire:set-l2`).
   Compare the address the command prints with the Aztec deploy output.
6. **Write the DAO proposal** (`pnpm governance:register-calldata`, files in `governance-out/`): a
   Safe Transaction Builder file for the proposer Safe, which calls the Aragon Admin plugin to
   execute `Interfold.registerE3Program(program)`, plus a decoded summary with the raw
   `to`/`value`/`data`. Give both to the Interfold foundation. It refuses a program without an L2
   address or one whose immutables differ from the reviewed inputs.
7. **Bind** once the DAO has executed it (`pnpm wire:bind`; it requires
   `Interfold.e3Programs(program)`), then **renounce** ownership (`pnpm wire:renounce`; it requires
   a bound Interfold and an L2 address, and nothing can be changed afterwards).
8. **Verify the sources on Etherscan** (`ETHERSCAN_API_KEY=… pnpm verify:etherscan`): every contract
   recorded for the network in `deployed_contracts.json` (the program and guest B's receipt
   verifier); `VERIFY_CONTRACT=<record name>` picks one, `VERIFY_DRY_RUN=true` prints the plan. The
   key is read from the environment and never printed.
9. Continue with `CrispFpc`, the board, server and keeper, then
   [After deploying](../contracts/README.md#after-deploying-testnet-and-mainnet).

Before the first poll (not a step of ours): the mainnet VRF subscription of the Interfold holds
about 1.5 ETH and each pending randomness draw reserves 1 ETH, so a second concurrent request
reverts `InsufficientSubscriptionBalance` until the Interfold team tops the subscription up.

`CRISP_OUTPUT_PIPELINE_BUDGET` is 86400 s (with the 10800 s finality window, 97200 s of the
Interfold's 604800 s compute window). It is what `validate` reserves for the compute side after the
input root is on L1: Avail bridge proofs of the last inputs (`AVAIL_PROOF_LEAD_SECONDS` 10800, the
VectorX lag), the FHE sum and guest A's proof (`AVAIL_GATE_COMPUTE_MARGIN_SECONDS`, 7200 by
default), guest B's proof on a separate prover, the held output waiting for its seal, and
`publishCiphertextOutput`. A larger value refuses rounds only if the DAO shortens the compute window
below it; a smaller one lets a round through with too little time for a queued prover and ends it as
a requester-paid compute timeout. It is an immutable of the program: a change is a redeploy and a
second DAO registration.

`pnpm test:fork` runs steps 1 and 3 to 7 on an anvil fork of mainnet
(`MAINNET_FORK_RPC_URL=<public mainnet RPC>`; optional `MAINNET_FORK_BLOCK` and `MAINNET_FORK_PORT`;
any variable of `deploy/mainnet-inputs.json` overrides its value): the scripts run as they would on
mainnet (`--network mainnetFork`), the proposer Safe is impersonated and sends the emitted
transaction exactly as written, the state is read back and quoted, and a real proof of guest B for
three inputs (`tests/fixtures/guest-avail-n3.json`) must verify on the deployed verifier while a
tampered one must not. Nothing reaches the real chain. Rehearse after any change to these scripts
and before the real deploy.
