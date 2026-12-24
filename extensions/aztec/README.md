# CRISP on Aztec

Voters register with ZKPassport and cast CRISP ballots on Aztec v6; Interfold, the committee and the
compute stay on Ethereum. The poll creator makes one L1 transaction (`Interfold.request`); voter
transactions are paid by Aztec's SponsoredFPC on the testnet and by `CrispFpc` (single-use tickets
the CRISP server issues against a credential) where there is none; every relay step is
permissionless (`keeper/`). See `../README.md` for the cross-chain flow.

| Path         | Contents                                                                                                                                                                                                                                                                            |
| ------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `l1/`        | `CRISPAztecProgram`: Inbox (ROUND, KEY) and Outbox (ROOT) adapter over `CRISPRemoteProgram`. `CRISPAztecListProgram` is the same for a fixed voter list, `CRISPAztecGatedProgram` for rounds whose voters pass gates (`contracts/README.md`).                                       |
| `contracts/` | aztec-nr `CrispFpc` (`contracts/crisp_fpc`: the fee payer of mainnet, with its design, funding and ops notes) and `CrispAztec`: ZKPassport registration (age, nationality), census LeanIMT, ballot verification, input LazyIMT, close. Vendored ZKPassport Aztec verifier/registry. |
| `sdk/`       | `@crisp-e3/aztec`: voter client, deploy, L1 helpers, round rules and nationality commitments, log readers, generated bindings.                                                                                                                                                      |
| `keeper/`    | Relay service: open round, relay and publish key, close round, submit root.                                                                                                                                                                                                         |
| `ingest/`    | Rust crate the CRISP server uses to read `INPUT_COMMITTED` logs.                                                                                                                                                                                                                    |
| `ops/`       | Host setup of the mainnet server and keeper: systemd units, SSM secrets loader, env templates, Caddy site, checks.                                                                                                                                                                  |
| `e2e/`       | Full-round harness on the Aztec local network (`pnpm test:e2e:aztec`) and mock-document ZKPassport proof tooling.                                                                                                                                                                   |

## Registration and nationality

The creator sets the round's rules in the custom parameters of `Interfold.request`:

```
abi.encode(uint256 numOptions, uint256 credits, uint256 minAge, bool allowMockDocuments,
           uint8 nationalityMode, string[] countries, uint256 nationalityCommitment)
```

`@crisp-e3/aztec` encodes and decodes it (`encodeCustomParams` / `decodeCustomParams`). `minAge` is
0 (no rule) to 99. `nationalityMode` is 0 none, 1 the voter's nationality is in `countries`, 2 it is
not (ICAO alpha-3 codes such as `DEU`, at most 200). `nationalityCommitment` is 0 without a
nationality rule and non-zero with one; L1 cannot check it against `countries`, and the SDK does not
either, so applications must recompute it from `RoundRules` and refuse a mismatch before offering
registration. `credits` is at least 1. `allowMockDocuments` is refused unless the deployment allows
mock documents (testnets only). Only the creator needs an Ethereum wallet.

The voter submits the ZKPassport proof from an Aztec account (fees by SponsoredFPC or `CrispFpc`) to
`CrispAztec.register*`, which verifies it in private and inserts the slot into the census; the SDK's
`client.register` picks the entry point that fits the round's rules. See `contracts/README.md` for
the entry points and the nationality commitment.

## Voter-list rounds

`CRISPAztecListProgram` and `CrispAztecList` run rounds for a fixed list of Ethereum addresses, one
vote each unless the list says otherwise. The creator's custom parameters are `abi.encode(uint256 numOptions, uint256 censusRoot)`
(`encodeListParams`), the root goes to Aztec in the ROUND message, and `cast` checks every ballot
against it. Nobody registers, and no server chooses or posts the root. Whoever requests the round
publishes the addresses: voters rebuild the tree from them (`censusFromList`; the leaves are in the
order of the list) and refuse a list with another root.

- **The slot is the voter's own address**, so anyone can see which addresses have a ballot or a
  mask. What a ballot says is secret.
- **The CRISP server knows more than the chain.** A staging pass is signed by the voter's wallet,
  whose public key is public, so the server can tell which listed address staged a ciphertext, and
  so who put a mask on someone else's slot. Hiding that needs a secret per voter and a step to
  register it, as votes rounds have.
- **Contract wallets cannot vote**: the ballot circuit checks an ECDSA signature by the listed
  address.
- **Votes can be weighted.** The leaves are `Poseidon(address, votes)`, so a list may give an address more than one vote
  (`censusFromList(addresses, votes)`). The contracts only see the root: whoever publishes the list publishes the votes with it and
  keeps their sum below `t`. A total made of few, unequal weights can show how a heavy voter voted. The voter-list gate takes only
  lists of one vote each.
- A round takes at most `min(t - 1, 65536)` inputs of the BFV parameter set, votes, re-votes and
  masks together.

## Design constraints

- **Round ids.** Aztec and the L1↔L2 messages key rounds by `roundId = e3Id & (2^96 - 1)` (an
  Interfold e3Id exceeds the BN254 field); the contract rebuilds the full e3Id for the EIP-712
  digests and `inputId`, which equal the L1 CRISP ones.
- **Trees.** The input tree is byte-identical to `CRISPProgram`'s, so the OpenVM guest and program
  server are unchanged. circom Poseidon costs ~271k L2 gas per hash, which caps both trees at 65,536
  leaves.
- **Ballot proof.** The voter proves only the two base circuits and `cast` verifies them
  (`contracts/README.md`). They are private arguments of `cast`, must be proved client-side and
  **must never leave the voter's device**.
- **Identity.** ZKPassport `compressed` outer proofs (bb 6.0.0, circuits release 0.23.0) are
  verified in the private `register*` functions, bound to the caller and the network (the app must
  bind the chain, `aztec_testnet` or `aztec`) and scoped per round: one registration per document
  per round, so a person with two documents can register twice.
- **Availability.** Ciphertexts stay off-chain: the server stages them against a **staging pass**
  and signs an `InputAvailability` attestation that `cast` verifies, as on L1.
- **Posting to Avail.** With `DATA_AVAILABILITY_MODE=avail` the server posts the ciphertext of every
  input the Aztec contract accepted to Avail (`submit_data`, content hash `keccak256(ct)`, the hash
  in the input's `INPUT_COMMITTED` log) and keeps the coordinates and the VectorX bridge proof of
  each post. Staged ciphertexts that were never cast are never posted. The server holds the
  computation of a round until every accepted input is posted (`numInputs` from the root on L1 is
  the count it waits for; leaf records of inputs ingested before this release are rebuilt from the
  stored round). Once the time left to the compute deadline no longer covers
  `AVAIL_PROOF_LEAD_SECONDS` plus `AVAIL_GATE_COMPUTE_MARGIN_SECONDS`, it logs an error with the
  number of unposted inputs on every check; `AVAIL_GATE_RELEASE_AT_DEADLINE=true` then lets the
  round compute anyway, which only makes sense for a program that does not itself refuse a tally
  without every post. Every post keeps being polled for its bridge proof until it has one, after its
  round ended too, and is given up after 14 days without one (also across restarts). Posting is
  idempotent across restarts; see the risks below.
- **Finality.** The ROOT message is consumable on L1 only after the Aztec epoch proof; deployments
  set `remoteFinalityWindow`.

## Proving the availability cover

A round of a program that enforces Avail availability on L1 (`availImageId() != 0`) is published
only with the proof of a second OpenVM guest, "guest B" (`guest-avail/`), appended to the compute
guest's. Proving it needs about 37 GB of RAM on a CPU (less on a GPU), more than the host that
serves CRISP, so by default the server proves nothing: it builds the input, holds the compute
guest's output, and **waits for a seal** that anyone may submit. In practice the operator of the
prover machine that proves the compute guest runs one script per round.

1. `GET {server}/availability/cover-input/{e3}` answers 425 with the indices that still lack a
   bridge proof until the round is ready (root on L1, every input posted and proven on Avail), then
   the journal, its SHA-256, the ranges, the `exe_commit` the executable must have, and the size and
   SHA-256 of the input; `.../input` is the input itself.
2. The worker proves it:
   `interfold-openvm-prover prove <config> <input.bin> <journal.bin> <seal.bin>`, which checks the
   proof against the journal before it writes the seal.
3. `POST {server}/availability/cover-seal/{e3}` with the seal. The server rebuilds the journal of
   the round as it stands and keeps the seal only if
   `availReceiptVerifier.verify(seal, availImageId, sha256(journal))` accepts it (an `eth_call`);
   then the held output is staged. A seal for another input, round or guest, or for a root that
   changed, is refused (422, 409).

`scripts/prove-cover.sh <server-url> <e3>` does all three, after checking that the executable in the
worker configuration is the pinned one and that the input and journal match the digests the server
announced. It also checks the VM commitment and does nothing if the cover is already ready. It works
in `${XDG_CACHE_HOME:-~/.cache}/crisp-cover/<server>/<round>` (or `WORK_DIR`), removed after a
success, and keeps the seal it proved and sends it again when the server is busy (429), the node is
unavailable (503) or the connection fails, and a plain re-run for the same journal submits the kept
seal without proving again. Exit codes: 0 done, 2 setup, 3 round not ready (cover still tracking), 4
cannot be covered, 5 unexpected answer, 6 a pin does not match, 7 input/journal digest mismatch, 8
server unreachable, 9 seal refused or not submitted.

**What the operator installs.** `scripts/setup-cover-prover.sh` does all of it and checks it against
the pins; [`docs/COVER_PROVER.md`](../../docs/COVER_PROVER.md) has the details, the cost and the
list of what must be kept forever.

- The availability guest's executable from the release: `guest-avail.vmexe`, whose SHA-256 and
  execution commitment are the `guest-avail` entry of
  [`openvm-images.json`](../../openvm-images.json). Use the released file: a local rebuild has
  another commitment (`scripts/repro-build.sh build guest-avail <dir>` reproduces it in the pinned
  container).
- `cargo-openvm` v2.0.2 and the keys of the same OpenVM setup as the compute guest's:
  `cargo openvm keygen` for the application key and `cargo openvm setup --evm` for the Halo2 proving
  key, KZG parameters and verifier (`~/.openvm`). Both guests share `openvm.toml`, so the VM
  commitment is the same and the compute guest's Halo2 setup is reused; only guest B's application
  key and executable differ.
- The worker `interfold-openvm-prover` (the compute guest's, CPU or CUDA) and a worker configuration
  for guest B: `prepare` and `write-config` with guest B's application key and `.vmexe`, as
  `crates/cli/scripts/openvm-compile.sh` of the Interfold repository does for the compute guest. Its
  `app_commit.app_exe_commit` must equal the pinned `exe_commit`. Export `OPENVM_PROVER_BIN` (or
  `OPENVM_PROVER_BIN_CUDA`) and `OPENVM_PROVER_CONFIG` for the script; it needs `curl`, `jq` and
  `xxd`.

The compute guest's proof and guest B's must not run at once on a machine that holds one of them:
give it memory for both, or run them one after the other. The server alerts while a held output
waits for a seal, and an error inside `AVAIL_PROOF_LEAD_SECONDS` plus
`AVAIL_GATE_COMPUTE_MARGIN_SECONDS` of the compute deadline. `scripts/cover-real-crypto.sh` runs the
whole path against the real receipt verifier on a local anvil (the real worker proves a synthetic
round; a tampered seal is refused with 422, a node outage is 503). A server with the memory can
prove it itself: set `COVER_PROVER_BIN` and `COVER_PROVER_CONFIG` (see `server/.env.example`); the
seal of that worker is checked the same way.

## Server

The CRISP server runs Aztec rounds with `PROGRAM_KIND=aztec`. One instance serves one program:
`E3_PROGRAM_ADDRESS` is the `CRISPAztecProgram` and the server does not serve L1 CRISP rounds. The
chain-agnostic seam is `extensions/core/remote-input` (crate `crisp-remote-input`); the Aztec side
is `extensions/aztec/ingest` (crate `crisp-aztec-ingest`); the integration is in
`server/src/server/{indexer/remote_input.rs,data_availability/remote_input.rs}`.

| Variable                                                                              | Meaning                                                                                                                                                                                                                                                                                  |
| ------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `PROGRAM_KIND`                                                                        | `crisp` (default), `aztec`, `aztec-votes`, `aztec-list` or `aztec-gated` (see below).                                                                                                                                                                                                    |
| `E3_PROGRAM_ADDRESS`                                                                  | The `CRISPAztecProgram` (L1). It is the `verifyingContract` of the availability attestation.                                                                                                                                                                                             |
| `AZTEC_NODE_URL`                                                                      | Aztec node JSON-RPC. Required.                                                                                                                                                                                                                                                           |
| `AZTEC_CONTRACT_ADDRESS`                                                              | The `CrispAztec` contract, 32 bytes hex. Required.                                                                                                                                                                                                                                       |
| `AZTEC_ATTESTATION_TTL_SECONDS`                                                       | Validity of an attestation, counted from the later of the Aztec and the local clock. Default 900.                                                                                                                                                                                        |
| `AZTEC_START_BLOCK`                                                                   | First Aztec block scanned for inputs. Unset scans from the first block.                                                                                                                                                                                                                  |
| `STAGING_PASS_VK_PATH`                                                                | Verification key of the staging pass circuit (`extensions/core/circuits/staging_pass/compiled/staging_pass.vk`). Required.                                                                                                                                                               |
| `STAGING_MAX_REQUESTS_PER_SLOT`                                                       | Staging passes one slot key may use per round: its ciphertext stagings, votes and masks together. Default 16.                                                                                                                                                                            |
| `STAGING_ALLOW_MOCK_ROUNDS`                                                           | Stage for rounds requested with `allowMockDocuments`. Default: only on a local chain (31337, 1337). A mock round's census is free to fill, so a public server leaves this off; a testnet server that serves mock rounds sets it to `true`.                                               |
| `STAGING_GATES`                                                                       | `aztec-gated` only: the Aztec addresses, comma-separated, of gates that limit how many voters a round can have. A round that names none of them is refused like a mock round.                                                                                                            |
| `STAGING_ROUND_SHARE_PERCENT`                                                         | The share of `DATA_AVAILABILITY_MAX_PENDING_BYTES` one round may fill with staged bytes, 1 to 100. Default 10. A round is also capped by its registrations times `STAGING_MAX_REQUESTS_PER_SLOT` times 1 MiB.                                                                            |
| `STAGING_ROOT_GRACE_SECONDS`                                                          | How long a census root stays acceptable after a newer one was first seen. Default 180; it must cover the time to prove a pass in the slowest client. 0 accepts only the newest root.                                                                                                     |
| `STAGING_UNPROVEN_ROOT_TTL_SECONDS`                                                   | How long a root that only an unproven Aztec block shows stays acceptable after the last read that confirmed it. Default 300.                                                                                                                                                             |
| `STAGING_RELEASE_EXPIRED`                                                             | Release uncast staged ciphertexts once their attestation expired, before their round ends. Default `false`: they stay until round cleanup, and the per-round quota bounds one round. Turn it on only with `AZTEC_NODE_URL` naming one node you operate (see Risks).                      |
| `STAGING_RELEASE_MARGIN_SECONDS`                                                      | With `STAGING_RELEASE_EXPIRED`: how long past its attestation's expiry an uncast staged ciphertext is kept, on the clock of the newest proven Aztec block the ingest read through. Default 3600. 0 releases at once.                                                                     |
| `STAGING_VERIFY_PER_MINUTE`                                                           | Staging passes verified per minute across all rounds. Default 600. Passes over the limit get 429 and are not spent.                                                                                                                                                                      |
| `STAGING_VERIFY_PER_ROUND_PER_MINUTE`                                                 | The same for one round, so a flood aimed at one round leaves the others their share. Default 240.                                                                                                                                                                                        |
| `BB_BINARY_PATH`                                                                      | The Barretenberg CLI that verifies passes, `bb` 6.0.0 exactly (checked at startup). Default `bb` on the `PATH`; the Docker image ships it.                                                                                                                                               |
| `BB_CRS_PATH`                                                                         | `bb`'s reference-string directory. Unset: `~/.bb-crs`, which `bb` fills from the internet on first use. The Docker image ships it.                                                                                                                                                       |
| `PRIVATE_KEY`                                                                         | Signs the attestations. The Aztec contract must be deployed with its public key (`GET /voting/remote-input/config`).                                                                                                                                                                     |
| `FEE_TICKET_KEY`                                                                      | secp256k1 secret of the **fee ticket** signer (a key of its own, never `PRIVATE_KEY`; its public key is the `CrispFpc` policy's signer). Unset: the fee routes answer 503. On mainnet it lives only here, never in the ops tooling. Full reference: "Fee tickets" in `server/Readme.md`. |
| `FEE_FPC_ADDRESS`                                                                     | The `CrispFpc` that pays (32-byte Aztec address).                                                                                                                                                                                                                                        |
| `FEE_L1_CHAIN_ID`, `FEE_ROLLUP_VERSION`                                               | The L1 chain the Aztec network settles on and its rollup version: 11155111 / 679261766 (testnet), 1 / 2070860440 (mainnet).                                                                                                                                                              |
| `FEE_ROUND_BUDGET_FJ`, `FEE_DAILY_BUDGET_FJ`                                          | Hard budgets of Fee Juice per round and per UTC day, decimal; each must cover one maximal ticket.                                                                                                                                                                                        |
| `FEE_RESERVED_SHARE_PERCENT`                                                          | The part of a round budget kept for registrations only. Default 30. Registration tickets are also refused for a document already registered (checked on re-issue); `PROGRAM_KIND=aztec-votes` and `aztec-list` refuse `FEE_TICKET_KEY`: they cannot issue tickets.                       |
| `FEE_MAX_FEE_PER_L2_GAS`, `FEE_MAX_FEE_PER_DA_GAS`                                    | Wei per unit of gas a ticket is counted at. Default: the policy's caps.                                                                                                                                                                                                                  |
| `FEE_REISSUES_PER_PASS`, `FEE_REISSUES_PER_IDENTIFIER`                                | Tickets beyond the first a staging pass tag (default 2) or a ZKPassport document (default 1) may get.                                                                                                                                                                                    |
| `FEE_INDEX_SLACK`                                                                     | Leaves a tree may gain between a ticket's issue and its use, which its gas limits cover. Default 32.                                                                                                                                                                                     |
| `FEE_CENSUS_COUNT_SLOT`, `FEE_INPUT_COUNT_SLOT`                                       | Storage slots of `CrispAztec`'s `census_count` and `input_count`, read to size a ticket; they follow the deployed version's layout.                                                                                                                                                      |
| `FEE_VERIFY_SLOTS`                                                                    | Registration proofs verified at once. Default 4.                                                                                                                                                                                                                                         |
| `FEE_TICKET_TTL_SECONDS`                                                              | Ticket lifetime before rounding down to a 10-minute boundary. Default 1500.                                                                                                                                                                                                              |
| `FEE_ZKPASSPORT_DOMAIN`, `FEE_ZKPASSPORT_REGISTRY`, `FEE_ZKPASSPORT_VALIDITY_SECONDS` | The deployment's ZKPassport domain (no registration tickets without it), registry (default: testnet's and mainnet's) and validity period (default 604800).                                                                                                                               |
| `FEE_ALLOW_MOCK_DOCUMENTS`                                                            | Mock documents and cast tickets on rounds that accept them. Default `false`; refused at startup when `FEE_L1_CHAIN_ID=1`.                                                                                                                                                                |

The server relays no inputs in this mode (`POST /voting/broadcast` and `/rounds/request` return
400); outside local chains `RELAY_MIN_BALANCE_ETH=0` satisfies the relay validation.

### `PROGRAM_KIND=aztec-votes`

The votes program has the same Aztec ingest (its input logs are identical), but its staging pass is
`staging_pass_votes`: it proves membership of a bound staging key, so `STAGING_PASS_VK_PATH` is
`extensions/core/circuits/staging_pass_votes/compiled/staging_pass_votes.vk`, and the roots a pass
may name are read from the `STAGING_KEY_BOUND` logs (tag 6) of any block, not from the census.
Inputs are still read from proven blocks only. The server also serves
`POST /voting/remote-input/enroll` (`server/Readme.md`), which relays the permissionless L1 `enroll`
so voters need no gas. `GET /voting/remote-input/config` answers `kind: "aztec-votes"`.

### `PROGRAM_KIND=aztec-list`

Serves a `CRISPAztecListProgram` and its `CrispAztecList`. The staging pass and its verification key
are those of `aztec`; the one root a pass may name is the voter list's, from the `CENSUS_ROOT` log
(tag 7) of the round. `GET /voting/remote-input/config` answers `kind: "aztec-list"`.

### `PROGRAM_KIND=aztec-gated`

Serves a `CRISPAztecGatedProgram` and its `CrispAztecGated`, whose rounds name the contracts
("gates") that decide who may register. The staging pass, its verification key and the logs are
those of `aztec`. Anyone can write a gate, and one that lets everybody in makes the census free to
fill, so the server stages only for rounds with at least one gate of `STAGING_GATES`: a voter has to
pass every gate, so one that limits the voters is enough. `STAGING_ALLOW_MOCK_ROUNDS=true` serves
all of them. There are no fee tickets for these rounds (`FEE_TICKET_KEY` is refused), because the
server cannot check who would pass a gate. `GET /voting/remote-input/config` answers
`kind: "aztec-gated"`.

### Round life cycle

The server starts a round when the committee key is indexed (no census, no Merkle root). Every 5
seconds it reads the `INPUT_COMMITTED` logs and pairs each with the bytes it staged; only blocks of
a proven epoch are read (`toBlock = proven + 1`), because the node drops the unproven blocks of an
epoch that is never proven and reuses their numbers. An input whose bytes the server never staged
stops ingestion of that round. On `InputRootSubmitted(e3Id, inputRoot, numInputs)`, once it holds
exactly `numInputs` inputs, it rebuilds the tree, computes only if the root equals `inputRoot` and
continues as an L1 CRISP round.

### Endpoints

`POST /voting/remote-input` (404 unless `PROGRAM_KIND=aztec`). `round_id` is the full Interfold E3
id (decimal), not the contract's 96-bit round id.

The body is
`{ round_id, slot, ciphertext, ciphertext_commitment, parent_index_plus_one, staging_pass: { proof, public_inputs } }`
(hex strings). It answers 400 when the staging pass is refused, the round is unknown, belongs to
another program or has a closed input window, or the ciphertext is empty, too large, or does not
re-commit to `ciphertext_commitment`; 429 beyond the rate limit; 503 on an infrastructure failure.
It does **not** verify the ballot proof: Aztec does. The answer is
`{ input_id, encrypted_vote_hash, expires_at, signature (64 bytes r||s, low-s), signer }`: an
EIP-712 signature over `InputAvailability(uint256 e3Id, bytes32 inputId, uint64 expiresAt)` in the
domain `("CRISP", "1", chainId, program)`, with the L1 program's `inputId`.

`GET /voting/remote-input/config` returns the program, chain and contract, the `signer` and
`signer_public_key` (`x || y`, the key the Aztec contract is deployed with) and
`staging_max_requests`.

### Staging pass

The server attests availability before the `cast`, so without a gate anyone could fill its storage
with bytes that are never cast, and asking for the slot's signature would let it tell a vote from a
mask. A pass (`extensions/core/circuits/staging_pass`, built by the SDK's `buildStagingPass`) proves
that **the sender holds the key of some slot registered in the round's census**, revealing neither
slot nor key. Its public inputs are `census_root`, `round_id`, `request_digest` (signed by the slot
key, so a pass cannot be replayed for other bytes), `max_requests` and a one-time `tag` of the slot
public key and a counter `k < max_requests`. Every staging, vote or mask, spends one tag; a mask is
staged with the masker's own slot's pass.

The server checks the public inputs, `max_requests`, an acceptable `census_root` and a fresh `tag`,
then the proof (`bb verify`). A tag stays spent when the request is refused for what the caller
sent. Census roots come from the `MEMBER_REGISTERED` logs. Tags are unlinkable to slots only while
the slot public key stays unpublished; the pass limits a key, not a person.

What a client does with a refusal (`stageWithNextPass`, used by `buildCast` for both circuits)
depends on whether the pass was spent:

| Refusal (`POST /voting/remote-input`)                                                                                                       | Status | Spent?                                                                                                                                  | The client                                                                                                                                                                                                                                                                                                                                                                                                                 |
| ------------------------------------------------------------------------------------------------------------------------------------------- | ------ | --------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `The staging pass names a census root this round has not had`                                                                               | 400    | no                                                                                                                                      | **Resends the same pass** every 5 s for 3 minutes: the server has not read that registration yet.                                                                                                                                                                                                                                                                                                                          |
| `The staging pass names a census root this round has superseded; prove against the newest census`                                           | 400    | no                                                                                                                                      | **Re-proves** the pass against a fresh census (`refreshStagingCensus`) with the **same counter**, at most 3 times; the ballot is not rebuilt.                                                                                                                                                                                                                                                                              |
| `The staging pass was already used`                                                                                                         | 400    | yes                                                                                                                                     | **Re-proves** with the **next counter**.                                                                                                                                                                                                                                                                                                                                                                                   |
| `This round is receiving too many staging passes, try again shortly` or `The server is checking too many staging passes, try again shortly` | 429    | no                                                                                                                                      | **Resends the same pass** after a pause of 5 s that doubles to 60 s, for 5 minutes; no new counter.                                                                                                                                                                                                                                                                                                                        |
| `The availability service is temporarily unavailable`                                                                                       | 503    | no, except when the server's own storage fails while recording the tag (the client then gets 'already used' and takes the next counter) | **Reports it.** This is the answer to any server-side failure, including a round at its share of the staging storage (`the staged inputs of this round are at its quota of N bytes`) or at what its registrations could stage (`...at what its registrations could stage, N bytes`); the server log names which. The share and census checks run before the tag is taken and the proof verified, so the pass is not spent. |
| Any other (`...proof is invalid`, `...not made for this request`, ...)                                                                      | 400    | the caller's                                                                                                                            | Reports it.                                                                                                                                                                                                                                                                                                                                                                                                                |

**Which roots are accepted.** The root a pass names says how large the sender's census was, so a
sender with a stale view, or one that stages right after registering, would stand out from the
others by the root it names. The server therefore accepts the round's newest root, and an older one
only for `STAGING_ROOT_GRACE_SECONDS` after it first saw a newer one (an honest sender that proved
against the previous root while another member registered still passes). The history of a round the
server reads for the first time, for instance after a restart, is not accepted: only its newest root
is. Roots that only unproven Aztec blocks show are kept apart, lapse after
`STAGING_UNPROVEN_ROOT_TTL_SECONDS` without a read that confirms them, and become permanent once a
proven block shows them. Clients must prove against the newest census, and a client that stages for
a small census still tells the server that the census is small.

**Rationing.** A junk proof of the right length costs one `bb verify` and needs only public data, so
verifications are counted before they run: `STAGING_VERIFY_PER_MINUTE` overall and
`STAGING_VERIFY_PER_ROUND_PER_MINUTE` per round. A request over a limit gets 429, spends nothing and
can be sent again. Rounds that accept mock documents are refused (`STAGING_ALLOW_MOCK_ROUNDS`).

The `INPUT_COMMITTED` log layout is in `contracts/README.md`; its first field is the tag and must
stay the literal `1`. The ingest is built with `INTERFOLD_ADDRESS` and maps each log's 96-bit
`round_id` to the full `e3Id`.

### Risks to know

- **Staged bytes are not ballot-backed**: a registered slot can stage up to
  `STAGING_MAX_REQUESTS_PER_SLOT` ciphertexts that are never cast. They are bounded by
  `DATA_AVAILABILITY_MAX_PENDING_BYTES` overall and `STAGING_ROUND_SHARE_PERCENT` of it per round
  (and no more than the round's registrations could stage), and with `STAGING_RELEASE_EXPIRED` on
  also by time: bytes whose attestation expired before the newest proven Aztec block, and that no
  accepted input uses, are released by the ingest loop; the rest, and all of them by default, stay
  until the round ends. The server keeps running byte counters, so a request reads two numbers
  rather than the store. Accounts can still request rounds directly on Interfold, and each costs a
  registration per staged key: the program contracts, not the server, decide who may open a round,
  and a server that does not trust that sets `STAGING_ALLOW_MOCK_ROUNDS=false` (the default off a
  local chain).
- **Releasing expired staged bytes is opt-in** (`STAGING_RELEASE_EXPIRED`, default off). The release
  deletes bytes on the strength of the timestamp of the newest proven Aztec block, and is safe only
  if the logs the ingest read cover that block. The ingest reads the proven tip, the logs and that
  timestamp in separate calls, and a load-balanced `AZTEC_NODE_URL` (a public provider) can answer
  them from backends at different heights, so coverage is not guaranteed there. The sweep has
  defences (the clock of a page is for the block its logs were asked up to, a pass counts as read
  only through the oldest page, the clock never goes backward, and bytes stay
  `STAGING_RELEASE_MARGIN_SECONDS` past their expiry), but none of them proves coverage. Turn it on
  only with `AZTEC_NODE_URL` naming one node you operate, or sticky routing to one, and after
  checking on it that `node_getPublicLogsByTags` with `toBlock = proven + 1` returns the logs
  through the proven tip (`node_getChainTips`), also while the node syncs. Off, staged bytes stay
  until their round ends and `STAGING_ROUND_SHARE_PERCENT` bounds what one round can hold.
- **Avail posting costs and limits.** One signer posts one ciphertext at a time and waits for Avail
  finality, so a round needs a pool (`AVAIL_SEEDS`, plus `AVAIL_SEED`) sized to its leaves; every
  post is paid from those accounts, including masks and superseded re-votes, because they are leaves
  too. Posting starts from `INPUT_COMMITTED` logs in blocks that are not proven yet, so an input in
  a block that is later dropped is paid for and unused. A post is recorded as an intent before it is
  sent and as coordinates right after, keyed by content hash. A crash between Avail accepting a call
  and the coordinates reaching the database can pay for one ciphertext twice, and a post that errors
  after Avail accepted it is retried. A failed post waits 30 s, doubling to 30 minutes; a failure
  before the submission (an unreachable endpoint, a refusal, an unfunded signer) costs nothing and
  never goes past that. From 8 failures at or after the submission (or a process that stopped during
  the call) a post is retried only every 6 hours, plus once after each process start, with one error
  alert per round and pass, so that an Avail stall cannot drain the signers (signer 0 also pays for
  the round's output); restarting the server after fixing the cause retries it at once. A server
  that lacks the bytes of an accepted input (another server's attestation made it) cannot post it,
  and the round is then held. The mock backend posts nothing and holds nothing back. Posting is not
  an L1 check: whether the program refuses a tally without it is decided by the program, not by this
  server.
- **One signer.** The attestation key is the server's `PRIVATE_KEY`. Rotating it requires a new
  Aztec deployment, and two servers cannot both serve one Aztec round.
- **Chain clocks.** `expires_at` is compared with the Aztec block time, which lags the wall clock on
  an idle chain; the server uses the later of the two before adding the TTL.

### Tests

```sh
cargo test -p crisp-remote-input -p crisp-aztec-ingest
cargo test -p crisp
scripts/check-staging-pass-artifacts.sh   # needs nargo 1.0.0-rc.3 and bb 6.0.0; CI runs it
```

The check rebuilds both staging pass circuits and fails when `compiled/*.vk` or the bytecode and ABI
of `compiled/*.json` differ from what the source produces (nargo's `hash` field depends on the build
environment and is ignored).
