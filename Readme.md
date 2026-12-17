# CRISP - Coercion-Resistant Impartial Selection Protocol

CRISP (Coercion-Resistant Impartial Selection Protocol) is a secret-ballot voting protocol built
with the Interfold. It uses fully homomorphic encryption (FHE) and distributed threshold
cryptography (DTC). Each voter encrypts a ballot in the browser. The Secure Process adds the
encrypted ballots, and a threshold committee of ciphernodes decrypts only the combined result, which
is public. On-chain contracts verify the proofs of the tally and of its decryption.

Vote masking makes receipts weaker, which makes coercion and vote buying more difficult. These
protections depend on the conditions in
[Privacy limits](https://docs.theinterfold.com/CRISP/introduction#privacy-limits). To learn more
about CRISP, read our
[blog post](https://blog.theinterfold.com/crisp-private-voting-secret-ballot-fhe-zkp-mpc/) or the
[documentation](https://docs.theinterfold.com/CRISP/introduction).

## Project Structure

CRISP follows a modern structure with clear separation of concerns, consistent with the Interfold
root structure.

```bash
CRISP/
├── client/                  # React frontend application (Vite + @crisp-e3/sdk)
├── server/                  # Rust coordination server & CLI
├── program/                 # FHE policy proved with OpenVM
├── packages/
│   ├── crisp-contracts/     # CRISP program contract + Hardhat deployment scripts
│   └── crisp-sdk/           # TypeScript helpers to generate a ZK proof
├── crates/                  # Rust libraries used by the server
├── circuits/                # Noir zero-knowledge circuits
├── scripts/                 # Development scripts for running, testing, and deployment
├── interfold.config.yaml      # Local ciphernode network config
└── docker-compose.yaml      # Optional multi-node deployment
```

### Interfold dependency

CRISP builds against one release of the [Interfold](https://github.com/theinterfold/interfold)
repository. Each kind of dependency names the release in its own file:

- `interfold-release.json`: the version, and the SHA-256 digest of each release asset that CRISP
  downloads. `scripts/interfold-release.mjs` downloads an asset and refuses it when the digest does
  not match. The assets are the interfold CLI, which `pnpm dev:setup` and CI install, and the
  circuit archive, which supplies the compiled `user_data_encryption` circuits.
- `Cargo.toml` and `guest/Cargo.toml`: the Rust crates (`e3-*`), Cargo git dependencies on the
  release tag.
- `circuits/lib/Nargo.toml` and `circuits/bin/*/Nargo.toml`: the Noir library (`interfold_lib`), a
  Nargo git dependency on the release tag.
- `package.json` and `packages/crisp-contracts/package.json`: the npm packages `@interfold/config`
  and `@interfold/contracts`.
- The ZK toolchain follows the release's `crates/zk/prover/versions.json` and `ci.yml`: `nargo`
  (`NOIR_TOOLCHAIN` in `.github/workflows/ci.yml`), the `bb_proof_verification` tag in
  `circuits/bin/fold*/Nargo.toml`, and `@aztec-foundation/bb.js` and `@noir-lang/noir_js` in
  `packages/crisp-sdk/package.json`. The `@noir-lang/noir_js` override in `client/package.json`
  tracks the published SDK and moves only with a production publish (see `RELEASING.md`).

To move to release `<version>`:

1. Set `version` in `interfold-release.json`, and set each digest to the SHA-256 of the asset in the
   release `v<version>`.
2. Set `tag = "v<version>"` on every `e3-*` dependency in `Cargo.toml` and `guest/Cargo.toml`, and
   on every `interfold_lib` dependency in the `Nargo.toml` files. Set the `fhe*` dependencies in
   `Cargo.toml` to the fhe.rs tag that the release's own `Cargo.toml` pins: their types cross the
   `e3-*` APIs.
3. Set the `@interfold/*` versions to `<version>`, and move the toolchain pins above when the
   release moved them.
4. Update the lockfiles:

   ```bash
   cargo update -p e3-sdk
   (cd guest && cargo update -p e3-safe)
   pnpm install
   ```

   Each `cargo update -p` command updates all crates from the interfold repository, because they
   share one git source.

5. Run `pnpm compute:vk-hash secure-8192`, then `pnpm compute:vk-hash insecure-64`, so that
   `circuits/lib/src/preset.nr` ends on the committed `insecure-64` preset. When a printed hash
   differs from the `*_EXPECTED_KEY_HASH_*` constant in `circuits/bin/fold/src/main.nr` or
   `circuits/bin/fold_onchain/src/main.nr`, replace the constant.
6. Run `pnpm build:presets:all`, which regenerates the verifiers in
   `packages/crisp-contracts/contracts/verifiers/` and restages both presets, then rebuild and check
   the SDK: `pnpm -C packages/crisp-sdk build:prod` and
   `CRISP_CHANNEL=latest pnpm -C packages/crisp-sdk check:presets`.

You can have an extended explanation of the single folders in the dedicated
[documentation](https://docs.theinterfold.com/CRISP/introduction#project-structure).

## Prerequisites

Before getting started, ensure you have installed:

- [Rust](https://rust-lang.org/tools/install/) — see `rust-toolchain.toml` for the pinned version
- [Foundry](https://getfoundry.sh)
- [NodeJS](https://nodejs.org/en/download) — CI uses 22.x (`NODE_VERSION` in
  `.github/workflows/ci.yml`). Odd-numbered releases such as 25.x make Hardhat print an unsupported
  version warning on every invocation
- [pnpm](https://pnpm.io)
- [MetaMask](https://metamask.io)
- [`yq`](https://github.com/mikefarah/yq) — `scripts/dev_cipher.sh` reads node addresses with it
- Noir toolchain: [`nargo`](https://noir-lang.org/docs/installation) and
  [`bb`](https://barretenberg.aztec.network/docs/getting_started). Install the versions CI pins,
  since other versions may not compile the circuits:
  - `nargo`: `noirup -v v1.0.0-rc.3` (`NOIR_TOOLCHAIN` in `.github/workflows/ci.yml`)
  - `bb`: version and per-platform checksums live in Interfold's
    [`crates/zk/prover/versions.json`](https://github.com/theinterfold/interfold/blob/v0.20.0/crates/zk/prover/versions.json)

Local development runs the unproved development runner unless `CRISP_REAL_PROOFS=1` (see
`crisp.dev.env.example`). Real proofs use OpenVM: build the workers, configure `program.openvm` in
`interfold.config.yaml`, and run `interfold program compile`. Follow
[`crates/openvm-prover/README.md`](https://github.com/theinterfold/interfold/blob/main/crates/openvm-prover/README.md). A machine with a working
CUDA GPU proves on it when the CUDA worker is configured; any other machine proves on the CPU.

The CRISP deployment reads the receipt identity `interfold program compile` wrote, unless
`OPENVM_APP_EXE_COMMIT`, `OPENVM_APP_VM_COMMIT`, and either `OPENVM_VERIFIER_ARTIFACT` with
`OPENVM_VERIFIER_SHA256` or `OPENVM_HALO2_VERIFIER` with `OPENVM_HALO2_RUNTIME_CODE_HASH` are set.
Outside `CRISP_UNPROVED_TEST=1`, it never selects a mock compute verifier. `CRISP_UNPROVED_TEST=1`
deploys `MockOpenVmReceiptVerifier`, which accepts every receipt. It works on the local chain (chain
ID 31337), and on Sepolia (chain ID 11155111) only with `ALLOW_SEPOLIA_UNPROVED_COMPUTE=true`. Every
other chain, mainnet included, refuses it. A Sepolia deployment with this verifier does not verify
compute proofs. It runs `program-runner dev`, the unproved development runner, instead of the OpenVM
service.

## Quick Start

The simplest way to run CRISP is:

```bash
git clone https://github.com/theinterfold/CRISP.git
cd CRISP

# Optional: choose local profile (copied to crisp.dev.env on first setup)
cp crisp.dev.env.example crisp.dev.env
# Edit CRISP_SKIP_PROOF_AGGREGATION and CRISP_BFV_PRESET (see docs/PROOF_AGGREGATION_AND_ZK.md)

# Install dependencies and build everything (creates server/.env from the example if missing)
pnpm dev:setup

# Start all services (Hardhat, contracts, ciphernodes, program server, coordination server, and UI)
pnpm dev:up
```

The program server accepts caller-supplied HTTP(S) callback URLs. It is a development-only test
service, does not authenticate callers or allowlist callback destinations, and must stay isolated
from production and untrusted networks.

`dev:up` runs `scripts/dev.sh`, which:

1. Starts the Hardhat node in `packages/crisp-contracts`
2. Deploys all contracts (Interfold, CRISPProgram, verifiers, registries) via
   `scripts/crisp_deploy.sh`
3. Watches the local mock randomness provider and fulfills each request in a later block
4. Starts ciphernodes using `interfold.config.yaml` via `scripts/dev_cipher.sh`
5. Launches the program server via `scripts/dev_program.sh`
6. Starts the coordination server (Rust) via `scripts/dev_server.sh` on port `4000`
7. Starts the React client via `scripts/dev_client.sh` on port `3000`

All services run concurrently and will automatically restart if needed.

### Running Individual Components

While `pnpm dev:up` runs everything together, you can also run components separately:

```bash
# Start only the Hardhat node
cd packages/crisp-contracts && pnpm hardhat node

# Start only the ciphernodes (requires Hardhat running).
# The argument is the ready-file the script creates once the nodes are registered.
./scripts/dev_cipher.sh ./.interfold/ready

# Start only the program server (requires ciphernodes)
./scripts/dev_program.sh

# Start only the coordination server (requires program server)
./scripts/dev_server.sh

# Start only the client (requires coordination server)
./scripts/dev_client.sh
```

### Additional Commands

```bash
# Recompile the Noir circuits and generate verifiers (insecure-64; pass secure-8192 for the other
# preset)
pnpm compile:circuits

# Open the interactive CLI to start voting rounds
pnpm cli

# Run end-to-end tests
pnpm test:e2e
```

## Configuration

### Ciphernode Configuration

The `interfold.config.yaml` file in the CRISP root directory configures the ciphernode network. It
sets `program.dev: false`. The local scripts override that with `E3_PROGRAM__DEV=true` unless
`CRISP_REAL_PROOFS=1`, so a local round uses the unproved development runner by default.

### OpenVM configuration

The real-proof compute service uses OpenVM. CRISP's guest is `guest/`, and its service is the
`program-runner` binary of `runner/`; the guest and the runner both link `program/`, the processor
and policy the contract agrees with. Follow the
[OpenVM guide](https://github.com/theinterfold/interfold/blob/main/crates/openvm-prover/README.md) to build the workers, then run
`interfold program compile` for the guest, keys, identity and service.

Set `program.dev: false` and supply deployment-local `program.openvm.prover_bin` and, on a GPU
machine, `program.openvm.prover_bin_cuda` paths. Do not put account keys, proving artifacts, or
machine-specific values in the shared configuration.

A new OpenVM deployment requires matching receipt and ciphertext-duty verifiers. Existing RISC Zero
deployments do not become compatible by changing the service configuration. Drain active rounds and
use a separate reviewed migration before changing a live verifier route. The old Boundless upload
and auction settings are not used by this backend.

### Encrypted-object data availability

Local development uses `DATA_AVAILABILITY_MODE=mock`. The mock keeps the full input and aggregate
ciphertext in the CRISP server database and produces a deterministic local receipt. It does not
model VectorX latency or Avail fees.

Ethereum mainnet uses Avail. On Sepolia, CRISP and the protocol ciphertext verifier use
`MockOpenVmReceiptVerifier`, which accepts every OpenVM receipt. Ethereum mainnet uses real OpenVM
verification. CRISPProgram on Ethereum mainnet is `0xa14F6b7FA442844cC2A914e68F1fa6Da98AEF9e9`, which
the Interfold v0.20.0 cutover registers and binds. CRISPProgram on Sepolia is `0x1b3a9c730b3D46Db0f9A57938F84cE3B58E49De4`, on the
Interfold v0.20.0 stack. It uses the real `AvailVectorXDataAvailabilityVerifier`
(`0x7a692d2417449FC8f232DF368564A6B0A25D0B23`, Sepolia bridge and VectorX): run its server with
`DATA_AVAILABILITY_MODE=avail` and the `AVAIL_*` values, and point the ciphernodes at Avail Turing
with `mode: avail`. The data-availability verifier of a program is immutable. Until 2026-12-04, while Avail Turing was
unavailable, the Sepolia program `0xeCA6589a150905E7a52111b18610cb098159bc22` used `MockCrispDataAvailabilityVerifier`
(`0x258EE786Cf73565eac606e09Ed93D40E349481BC`) with `mode: mock_http`; that program is retired. Its two Noir verifiers
come from the circuits in this directory, built with Noir `v1.0.0-rc.3` and bb `6.0.0`.

The next paragraph applies to a deployment on mock data availability only.

Those nodes read every E3 output from this server, so another E3 program on the same mock must
have its output here too. The receiving server sets `EXTERNAL_OUTPUTS_MAX_BYTES`; the server of the
other program sets `EXTERNAL_OUTPUT_UPLOAD_URL` to this server's `/availability` route. Once Interfold
references the output (`publishCiphertextOutput`), that server sends it with
`PUT /availability/objects/<keccak256>?e3_id=<id>` and the raw bytes as the body. It repeats the
upload after a restart and retries a transient failure with a growing delay until the decryption
deadline; a final refusal is logged as an error and not retried. The CRISP server stores only the
hash that Interfold holds as the output of an E3 in `CiphertextReady`, before its decryption
deadline, so the route needs no credentials. It drops each output after that deadline. Nodes retry
a missing output, so an upload after the publication is in time.

Before starting the CRISP server with Avail:

1. Register an Avail App ID for CRISP.
2. Fund a dedicated Avail account that can pay for every `submit_data` transaction.
3. Keep the server database durable. It stores each pending publication until its VectorX proof is
   available and resumes the job after a restart.
4. Deploy CRISP with `INPUT_AVAILABILITY_SIGNER` set to the Ethereum address derived from the
   server's `PRIVATE_KEY`. On every network, the server `PRIVATE_KEY` must be the key of the signer
   address that CRISPProgram stores. The current Sepolia deployment used
   `CRISP_UNPROVED_TEST=1 ALLOW_SEPOLIA_UNPROVED_COMPUTE=true USE_MOCKS=true MOCK_DATA_AVAILABILITY=false`.
   `USE_MOCKS=true` deploys the mock voting token and selects the mock data-availability verifier,
   unless `MOCK_DATA_AVAILABILITY=false` keeps Avail. It does not select a compute mock: every
   network except the isolated local chain deploys the real OpenVM receipt verifier, unless
   `CRISP_UNPROVED_TEST=1` and `ALLOW_SEPOLIA_UNPROVED_COMPUTE=true` opt in to the unproved verifier
   on Sepolia. Ciphernodes read only the aggregate output, not the inputs (the server alone reads
   inputs), but they read it from one data-availability source, so keep Avail on a shared network.
   A Sepolia ciphernode with `mode: mock_http` cannot fetch the outputs and stalls
   decryption. VectorX proves Avail blocks to Sepolia with a lag of about two hours, so a round result
   arrives a few hours after its input window closes.
5. Schedule voting after the current on-chain committee setup budget. The server reads that bound
   from `CRISPProgram.earliestVotingStart()` and adds `VOTING_START_BUFFER_SECONDS` for transaction
   mining. `E3_DURATION` starts at that fixed voting time; it covers voting plus the VectorX
   finalization tail, not committee setup.

The server signs a 10-minute commitment payload only after it stores and validates the complete
ciphertext. If the commitment does not reach Ethereum before that payload expires, the server waits
for Ethereum finality, releases the uncommitted bytes, and lets the voter stage the vote again.

```dotenv
# Sepolia + Avail Turing
DATA_AVAILABILITY_MODE=avail
AVAIL_RPC_URL=https://turing-rpc.avail.so/rpc
AVAIL_BRIDGE_API_URL=https://turing-bridge-api.avail.so
AVAIL_APP_ID=<registered-app-id>
AVAIL_SEED=<dedicated-funded-secret-uri>
AVAIL_PROOF_LEAD_SECONDS=10800
# Unfinished objects are refused once they reach this capacity. Size it for the largest supported
# round and monitor the server volume. Default: 1 GiB.
DATA_AVAILABILITY_MAX_PENDING_BYTES=1073741824
# Input-window duration after voting starts. The minimum production example is 4 hours:
# 1 hour voting + 3 hours VectorX finalization. Twelve hours provides 9 hours of voting.
E3_DURATION=43200
# Extra time for the E3 request transaction to be mined before the fixed voting start.
# Default: 120 seconds.
VOTING_START_BUFFER_SECONDS=120

# Required by the cron client and the protected POST /rounds/request endpoint.
# Use a nonempty secret whenever the endpoint is exposed.
CRON_API_KEY=<random-secret>

# Remote cron targets must use HTTPS. Plain HTTP is accepted only for loopback development.
INTERFOLD_SERVER_URL=https://crisp.example

# Ethereum mainnet uses these two endpoints instead:
# AVAIL_RPC_URL=https://avail-rpc.publicnode.com/
# AVAIL_BRIDGE_API_URL=https://bridge-api.avail.so
```

Do not embed `CRON_API_KEY` in a browser bundle. Use it only from protected automation. The cron
client and SDK round-request method reject remote plain HTTP and redirects before they send the
secret. Plain HTTP is accepted only for `localhost`, `127.0.0.0/8`, and `[::1]` development
endpoints.

DAO deployments can set `DEFER_PROTOCOL_WIRING=true` to deploy CRISP before the governance wiring
transaction. On Ethereum mainnet, the deployment also requires `ALLOW_MAINNET_DEFERRED_WIRING=true`
as an explicit acknowledgement that CRISP is unusable until the DAO batch is executed and validated.
Keep E3 requests paused throughout that interval.

The server first validates the Noir proof and durably stores the exact encrypted bytes. It signs a
compact proof commitment only after storage succeeds. The server relays that commitment, or the
voter submits it from their wallet, and the voter can then leave. Relaying is configurable in
`server/.env.example`, and it is off on Ethereum mainnet by default. The server publishes the
ciphertext to Avail, waits for the official VectorX proof, and finalizes the input without the
voter. The proof transaction reserves the input's tree index immediately, so masks and revotes can
still extend it during the VectorX wait. CRISP refuses the aggregate computation while any input is
not finalized.

The relay has per-slot and per-round limits, and anyone can use up the relayed inputs of a slot with
masks. Past a limit, the voter's wallet sends the commitment, which shows the voter's address. The
voter must confirm it before the commitment cutoff of the round: stay on the page, or come back and
repeat the action. Otherwise the input is lost.

Each distinct input gets its own job, so a pending mask cannot block a vote for the same slot. The
service limits the total bytes held by unfinished jobs, which bounds abandoned signed inputs without
deleting data that Ethereum already accepted. After Avail and Ethereum accept an object, the service
removes its staging copy because Avail is then the recovery source.

The aggregate ciphertext follows the Avail and VectorX path after its OpenVM proof is ready.

Each accepted Ethereum reference contains `keccak256(exact bytes)`. The CRISP server and ciphernodes
re-hash retrieved bytes before they use them. An App ID helps indexing, but it is not a security
boundary.

### Environment Variables

The `pnpm dev:setup` command automatically creates `.env` files for the server and client from the
`.env.example` templates (if they don't already exist).

After `pnpm dev:up`, contract addresses are written automatically to `interfold.config.yaml`,
`server/.env`, and `client/.env` (no manual copy from `deployed_contracts.json`).

### DKG proof aggregation and on-chain ZK

Edit **`crisp.dev.env`** (created from `crisp.dev.env.example` on first `pnpm dev:setup`):

| Variable                       | Default       | Effect                                                                |
| ------------------------------ | ------------- | --------------------------------------------------------------------- |
| `CRISP_BFV_PRESET`             | `insecure-64` | BFV preset for aggregation circuits and the server `E3_PARAM_SET`     |
| `CRISP_SKIP_PROOF_AGGREGATION` | `true`        | Ciphernode-only local-dev skip; also selects mock verifier deployment |

`pnpm dev:setup` applies this profile and installs the matching interfold CLI. `pnpm dev:up`
deploys contracts using the same flags.

**Re-run `pnpm dev:setup` after changing `CRISP_SKIP_PROOF_AGGREGATION`.** The setting is only
honoured by an `interfold` binary built with the matching `test-only-skip-proof-aggregation` Cargo
feature, so `dev:setup` selects the build from the profile and reinstalls the CLI. The release
publishes the test-only build for Linux x86_64 only; on other platforms `dev:setup` builds it from
the release tag with `cargo install`. Running `dev:up` against a binary from the other profile makes
every ciphernode exit at startup; `dev_cipher.sh` now aborts with the node status table instead of
continuing. Note that `~/.cargo/bin/interfold` is shared — a `dev:setup` in another project
overwrites the binary this profile installed.

See **[docs/PROOF_AGGREGATION_AND_ZK.md](./docs/PROOF_AGGREGATION_AND_ZK.md)** for modes, address
sync, and troubleshooting (`VkHashMismatch`, etc.).

### Vercel (CRISP client)

Deploy from **`client`**. The build uses the published **`@crisp-e3/sdk`** package on
npm (`pnpm install --ignore-workspace`), not the workspace. The published SDK package
already contains the staged preset circuits, so Vercel does not compile Noir circuits.

- **Project root directory:** `client`
- **`vercel build` in CI:** run from the **repository root** (not `cd client` first)
- Optional Vercel env: `ENABLE_EXPERIMENTAL_COREPACK=1`

Commit `client/pnpm-lock.yaml` after dependency bumps
(`pnpm install --ignore-workspace` in that directory) for reproducible installs.

## Publishing packages to npm

In order to publish a new version of the CRISP packages to npm, select the release channel:

```sh
pnpm publish:packages --channel prod x.x.x
pnpm publish:packages --channel testing x.x.x-insecure.0
```

## Contributing

We welcome and encourage community contributions to this repository. Please ensure that you read and
understand the [Contributor License Agreement (CLA)](https://github.com/gnosisguild/CLA) before
submitting any contributions.

### Branch Cleanup Policy

To help keep the repository clean and maintainable, we automatically delete merged branches after
**7 days**.  
You can control this behavior using **PR labels**:

| Label            | Effect                                        |
| ---------------- | --------------------------------------------- |
| `keep-branch`    | ❌ Branch will not be deleted                 |
| `archive-branch` | 🏷️ Branch will be **tagged** and then deleted |
| _no label_       | 🗑️ Branch will be deleted (no tag preserved)  |

> Only apply these labels **before merging** your PR if you want to preserve history or keep the
> branch alive.

## Security and Liability

This project is provided **WITHOUT ANY WARRANTY**; without even the implied warranty of
**MERCHANTABILITY** or **FITNESS FOR A PARTICULAR PURPOSE**.

## License

This repository is licensed under the [LGPL-3.0+ license](../../LICENSE.md).
