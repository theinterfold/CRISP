# CRISP on Aztec: end-to-end round

One full round of the Aztec program on a local Aztec v6 network, with real components throughout: it
deploys the Interfold + CRISP stack, `CRISPAztecProgram` (L1) and `CrispAztec` (L2, with the
vendored ZKPassport registry); starts five ciphernodes, the program server, the CRISP server
(`PROGRAM_KIND=aztec`) and the keeper; runs `Interfold.request` and the DKG; registers four voters
with real mock-document ZKPassport proofs (age 18+, nationality in `[ZKR, DEU]`: `outer_count_6`);
casts four votes and one mask (a zero ballot on a slot that already voted, which must not change the
tally) and checks that two tampered ballots (an altered encryption ciphertext commitment, the
encryption and crisp proofs swapped) are refused where the transaction is proven; warps the clock
past the input window, lets the keeper close the round and submit the root, and checks that the
decoded tally equals `[20, 20]` (voters 1-2 pick option 0, voters 3-4 option 1, ten credits each).

```sh
pnpm test:e2e:aztec           # up, round, down (down also on failure; CRISP_E2E_KEEP=1 leaves the stack up)
pnpm test:e2e:aztec:up        # deploy and start the services
pnpm test:e2e:aztec:round     # a round against a running stack (repeatable: each run is new E3s)
pnpm test:e2e:aztec:down      # stop everything and restore the repo files the deploy scripts rewrite
```

With `CRISP_E2E_KIND=list` the round is a voter-list one (`CRISPAztecListProgram`, `CrispAztecList`,
`PROGRAM_KIND=aztec-list`): nobody registers, the four voters are the addresses on the list, the
expected tally is `[2, 2]`, and two more ballots must be refused, both from an address that is not
on the list: one by the CRISP server, and one by Aztec although it carries a valid attestation. Set
it for every command of a run.

With `CRISP_E2E_KIND=gated` the round names two gates (`CRISPAztecGatedProgram`, `CrispAztecGated`,
`PROGRAM_KIND=aztec-gated`): each of the four voters registers a fresh voting key with a
mock-document proof and the signature of a listed wallet. Four registrations must be refused: a
listed wallet with a document proof made for another account, a document with a wallet that is not
on the list, and a wallet or a document that has registered already.

Logs of every service and deploy step are in `extensions/aztec/e2e/.work/logs/`, the state
(addresses, pids) in `.work/state.json`, and the result of the round (tally, every transaction hash)
in `.work/report.json`. The ZKPassport mock-proof tooling is in
[`zkpassport/`](zkpassport/README.md).

## Prerequisites

- A running Aztec v6 local network (`aztec start --local-network`): node on `:8080`, anvil on
  `:8545` (chain 31337). The harness never starts or stops it, and never starts another anvil.
- `node` 24, `pnpm` 10, a Rust toolchain, and `aztec-nr` artifacts at
  `extensions/aztec/contracts/target/` (`aztec compile`).
- Network access on first use (interfold release assets, `bb`, `circuits2.zkpassport.id`), free
  ports `4000`, `13151`, `13415`, `8090`, and several GB of disk.

## Mainnet deployment

- `pnpm deploy:aztec-mainnet <init|status|bridge|claim|crisp|fpc|deploy-admin|admin-call|check-signer|forget>`:
  deploy `CrispAztec` and `CrispFpc` to an Aztec network; the one path that sends to the Aztec
  mainnet. Dry run by default; `--send` (and on the mainnet a typed confirmation) sends. See "The
  deployment driver" in [`../contracts/README.md`](../contracts/README.md#the-deployment-driver).
  Needs the workspace built (`pnpm build:sdk`, `pnpm -C extensions/aztec/sdk build`).
  `pnpm sign-admin-hash <outer hash>` signs what `admin-call` asks the FPC admin's signer to sign,
  on the machine that holds its key; `pnpm test` runs the unit tests of the pure checks (pins,
  signer evidence, signatures) with Node's test runner, offline.

## `CrispFpc` tools

- `pnpm fpc <command>`: operate a `CrispFpc` on a live network (testnet): deploy, fund, policy,
  admin handover, `prove`, `costs` (`src/fpc.ts`; the runbook is
  `../contracts/crisp_fpc/README.md`). The admin key lives in its own state file, apart from the ops
  state. The ops state's ticket key is a **testnet-only** key for the ops proofs (`prove`, `ticket`)
  and the testnet policy: on a mainnet node `fpc init` makes none, every command refuses a state
  file that holds one, and `ticket` / `prove` / `deploy` / `set-policy` sign and send nothing there.
  The mainnet ticket key lives only on the CRISP server.
- `pnpm fpc:local`: the ticket rules end to end on a local network (`aztec start --local-network`):
  a valid ticket sponsors a transaction and the FPC is debited the receipt's fee; the same ticket,
  an expired one, a foreign signature, a teardown allowance and gas above the cap are refused; a
  transaction whose app call reverts in public is included, paid by the FPC, and spends its ticket.
  It deploys its own FPC, bridges Fee Juice from the local anvil (account 9 of the mnemonic below)
  and warps the clock past the policy's one-hour delay. It is **not in CI**: no workflow starts a
  local network, and neither does `pnpm e2e` (which needs one already running). If :8080 / :8545 are
  taken, start the network elsewhere and point the script at it:
  `AZTEC_PORT=18080 AZTEC_ADMIN_PORT=18880 ANVIL_PORT=18545 P2P_PORT=40411 aztec start --local-network`,
  then `AZTEC_NODE_URL=http://localhost:18080 L1_RPC_URL=http://localhost:18545 pnpm fpc:local`
  (about 100 s once the network is up). Last run: 2026-12-15, all checks passed, including the
  reverting call (the script sends it through the base wallet's `sendTx`: the embedded wallet's
  pre-simulation stops at a public revert).

## Accounts

The local network's sequencer publishes to L1 from the default anvil mnemonic's index 0, so the
harness never sends from it (a second sender would race its nonce). Its own accounts come from the
mnemonic `legal winner thank year wave sausage worth useful legal winner thank yellow` (override
with `CRISP_E2E_MNEMONIC`), funded through `anvil_setBalance`: 0 deployer, 1 CRISP server key, 2
poll creator, 3 keeper. The ciphernodes use the anvil mnemonic's accounts 1-5.

## How it deviates from `scripts/dev.sh`

- **Dashboard port 8090** (the repo config's 8080 is the Aztec node's); the harness writes its own
  config to `.work/interfold.config.yaml`.
- **Pinned release CLI, full proof aggregation** (`ENABLE_ZK_VERIFICATION=true`). With your own
  binary built with the test-only skip-aggregation feature, set
  `INTERFOLD_BIN=<path> CRISP_E2E_SKIP_PROOF_AGGREGATION=true`.
- **Compute is the dev (unproved) program** (`E3_PROGRAM__DEV=true`, `CRISP_UNPROVED_TEST=1`, mock
  OpenVM receipt verifier); the voters' base proofs, the ZKPassport proofs, the Aztec contract and
  the outbox witness are real.
- **An idle local network builds no blocks**, so L1→L2 messages are never included. While a round
  runs, the harness asks the node's debug API for an empty block every 8s (`warpL2TimeAtLeastBy(1)`,
  `CRISP_E2E_PUMP_MS`).
- **No availability cover.** The programs refuse an output until a cover proves that every input is
  on Avail, and a local network has no Avail. The harness clears the availability image id in the
  deployed program, so the server does not look for a cover, and zeroes the round's input count once
  its root is in, so the program does not ask for one (`dropAvailabilityCover`, `forgetInputCount`
  in `src/stack.ts`). The cover has its own check, `scripts/cover-real-crypto.sh`.
- **The clock is warped**: 24h once by the ZKPassport registry seeding, then to `inputStart` and to
  `inputEnd`. Chain time runs ahead of wall-clock time.
- **Repo files are snapshotted and restored.** The deploy scripts rewrite `interfold.config.yaml`,
  `packages/crisp-contracts/deployed_contracts.json`, `extensions/aztec/l1/deployed_contracts.json`,
  `server/.env` and `client/.env`; `down` puts them back.
- `E3_PARAM_SET=4` (insecure-64 BFV) and a 3-member committee (`E3_COMMITTEE_SIZE=0`): the dev
  preset.

## Knobs

`CRISP_E2E_VOTING_SECONDS` (3600), `CRISP_E2E_PUMP_MS` (8000), `CRISP_E2E_KEEPER_POLL_MS` (5000),
`CRISP_E2E_DKG_TIMEOUT_S` (1200), `CRISP_E2E_MEMBERS_TIMEOUT_S` (1200, registration),
`CRISP_E2E_ROOT_TIMEOUT_S` (1500), `CRISP_E2E_COMPUTE_TIMEOUT_S` (1800), `AZTEC_NODE_URL`,
`L1_RPC_URL`, `CRISP_E2E_WORK`, `RUST_LOG`.

## Token-weighted round on Sepolia + the Aztec testnet (`testnet:votes`)

`src/testnet-votes.ts` drives a `CRISPAztecVotesProgram` round on public networks, one step per
command (each can be rerun): `prep` (mint votes to the voters, self-delegate), `request <label>`
(the creator's `Interfold.request`), `vote <e3Id>` (enroll, bind staging keys, build and cast every
ballot; `ONLY_VOTERS=3` casts one voter, `VOTER_SERVER_URLS='{"3":"http://…"}'` stages a voter with
another server of the same signer: the voter's leaf is then accepted on Aztec but never posted to
Avail by the main server, which is how the withheld-ballot negative of the availability cover is
run) and `status <e3Id>`. It reads a state file (`STATE`, addresses and the voters' throwaway keys)
and `DEPLOYER_KEY` / `CREATOR_KEY` from the environment; Sepolia sends use a fixed 0.05 gwei price.
The L1 side of the cover test (a real Halo2 verifier and the guest-avail receipt verifier on
Sepolia) is `pnpm -C ../l1 deploy:testnet-avail-verifier`; The voting token is any ERC20Votes with
an open mint: deploy `MockVotesToken` (`../l1/contracts/test`).
