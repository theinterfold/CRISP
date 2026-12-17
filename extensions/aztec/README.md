# CRISP on Aztec

Voters register with ZKPassport and cast CRISP ballots on Aztec v6; Interfold, the committee and the compute stay on Ethereum.
The poll creator makes one L1 transaction (`Interfold.request`); voter transactions are paid by Aztec's SponsoredFPC on the testnet and by `CrispFpc` (single-use tickets the CRISP server issues against a credential) where there is none; every relay
step is permissionless (`keeper/`). See `../README.md` for the cross-chain flow.

| Path | Contents |
| --- | --- |
| `l1/` | `CRISPAztecProgram`: Inbox (ROUND, KEY) and Outbox (ROOT) adapter over `CRISPRemoteProgram`. |
| `contracts/` | aztec-nr `CrispFpc` (`contracts/crisp_fpc`: the fee payer of mainnet, with its design, funding and ops notes) and `CrispAztec`: ZKPassport registration (age, nationality), census LeanIMT, ballot verification, input LazyIMT, close. Vendored ZKPassport Aztec verifier/registry. |
| `sdk/` | `@crisp-e3/aztec`: voter client, deploy, L1 helpers, round rules and nationality commitments, log readers, generated bindings. |
| `keeper/` | Relay service: open round, relay and publish key, close round, submit root. |
| `ingest/` | Rust crate the CRISP server uses to read `INPUT_COMMITTED` logs. |
| `e2e/` | Full-round harness on the Aztec local network (`pnpm test:e2e:aztec`) and mock-document ZKPassport proof tooling. |

## Registration and nationality

The creator sets the round's rules in the custom parameters of `Interfold.request`:

```
abi.encode(uint256 numOptions, uint256 credits, uint256 minAge, bool allowMockDocuments,
           uint8 nationalityMode, string[] countries, uint256 nationalityCommitment)
```

`@crisp-e3/aztec` encodes and decodes it (`encodeCustomParams` / `decodeCustomParams`). `minAge` is 0 (no rule) to 99.
`nationalityMode` is 0 none, 1 the voter's nationality is in `countries`, 2 it is not (ICAO alpha-3 codes such as `DEU`, at most
200). `nationalityCommitment` is 0 without a nationality rule and non-zero with one; L1 cannot check it against `countries`, and the
SDK does not either, so applications must recompute it from `RoundRules` and refuse a mismatch before offering registration.
`credits` is at least 1. `allowMockDocuments` is refused unless the deployment
allows mock documents (testnets only). Only the creator needs an Ethereum wallet.

The voter submits the ZKPassport proof from an Aztec account (fees by SponsoredFPC or `CrispFpc`) to `CrispAztec.register*`, which verifies it
in private and inserts the slot into the census; the SDK's `client.register` picks the entry point that fits the round's rules.
See `contracts/README.md` for the entry points and the nationality commitment.

## Design constraints

- **Round ids.** Aztec and the L1↔L2 messages key rounds by `roundId = e3Id & (2^96 - 1)` (an Interfold e3Id exceeds the BN254
  field); the contract rebuilds the full e3Id for the EIP-712 digests and `inputId`, which equal the L1 CRISP ones.
- **Trees.** The input tree is byte-identical to `CRISPProgram`'s, so the OpenVM guest and program server are unchanged. circom
  Poseidon costs ~271k L2 gas per hash, which caps both trees at 65,536 leaves.
- **Ballot proof.** The voter proves only the two base circuits and `cast` verifies them (`contracts/README.md`). They are
  private arguments of `cast`, must be proved client-side and **must never leave the voter's device**.
- **Identity.** ZKPassport `compressed` outer proofs (bb 6.0.0, circuits release 0.23.0) are verified in the private `register*`
  functions, bound to the caller and the network (the app must bind the chain, `aztec_testnet` or `aztec`) and scoped per round: one registration per document per round, so a person with two documents
  can register twice.
- **Availability.** Ciphertexts stay off-chain: the server stages them against a **staging pass** and signs an `InputAvailability`
  attestation that `cast` verifies, as on L1.
- **Posting to Avail.** With `DATA_AVAILABILITY_MODE=avail` the server posts the ciphertext of every input the Aztec contract
  accepted to Avail (`submit_data`, content hash `keccak256(ct)`, the hash in the input's `INPUT_COMMITTED` log) and keeps the
  coordinates and the VectorX bridge proof of each post. Staged ciphertexts that were never cast are never posted. The server
  holds the computation of a round until every accepted input is posted (`numInputs` from the root on L1 is the count it waits
  for; leaf records of inputs ingested before this release are rebuilt from the stored round). Once the time left to the compute
  deadline no longer covers `AVAIL_PROOF_LEAD_SECONDS` plus `AVAIL_GATE_COMPUTE_MARGIN_SECONDS`, it logs an error with the number
  of unposted inputs on every check; `AVAIL_GATE_RELEASE_AT_DEADLINE=true` then lets the round compute anyway, which only makes
  sense for a program that does not itself refuse a tally without every post. Every post keeps being polled for its bridge proof
  until it has one, after its round ended too, and is given up after 14 days without one (also across restarts). Posting is idempotent across restarts; see the risks below.
- **Finality.** The ROOT message is consumable on L1 only after the Aztec epoch proof; deployments set `remoteFinalityWindow`.

## Availability cover prover

A round of a program that enforces Avail availability on L1 (`availImageId() != 0`) is published only with the proof of a second
OpenVM guest, "guest B" (`guest-avail/`), appended to the compute guest's. Proving it needs about 37 GB, more than the host that
serves CRISP has, so it runs on the **prover machine that proves the compute guest**, as the `cover-prover` service
(`crates/cover-prover`) beside `program-runner openvm`. It drives the same `interfold-openvm-prover` worker, configured like the
compute guest's, and the CRISP server reaches it as it reaches the program server, with its own URL and a bearer token.

How a proof goes: the server builds guest B's input from the posts and bridge proofs it holds and checks it natively (the
`avail-cover` crate predicts the journal), then `PUT`s the journal and input to `{COVER_PROVER_URL}/cover/jobs/{sha256(journal)}`
and polls `GET` on that URL. The service keeps each job on disk, proves one at a time, and serves the seal with the execution
commitment it was made for; the server refuses a seal for any other than `COVER_EXE_COMMIT`, deletes the job and keeps the
seal. The job's name is the digest of the journal (chain, program, round, input root, count, ranges), so a restart of either
side finds the job instead of proving again, a stale root is never proved (the server drops a seal whose root changed), and the
compute guest's output is held on the server until the seal arrives.

**What the operator installs on the prover machine**

1. The availability guest's executable from the release: `guest-avail.vmexe`, whose SHA-256, execution commitment and VM
   commitment are the `guest-avail` entry of [`openvm-images.json`](../../openvm-images.json) (a local rebuild has another
   commitment: use the released file, or `scripts/repro-build.sh guest-avail` in the pinned container).
2. The keys of the **same OpenVM setup** as the compute guest's: the application key and aggregation key that
   `cargo openvm keygen` writes, the Halo2 proving key, KZG parameters and EVM verifier from `cargo openvm setup --evm`
   (`~/.openvm`). Both guests share `openvm.toml`, so the VM commitment is identical and the compute guest's Halo2 setup is
   reused; only the application key and executable are guest B's.
3. A worker configuration for guest B: `interfold-openvm-prover prepare` and `write-config` with guest B's application key and
   `.vmexe` (as `openvm-compile.sh` does for the compute guest). Its `app_commit.app_exe_commit` must equal the
   `guest-avail` `exe_commit` of `openvm-images.json`.
4. The service: `cargo build --release --bin cover-prover` (the runner image `runner/Dockerfile` contains it: run it with
   `--entrypoint ./target/release/cover-prover`, and note that the image's default `CMD ["openvm"]` is passed to the entrypoint and ignored by `cover-prover`). The worker binaries are the ones of the compute guest.

| `cover-prover` variable | |
|---|---|
| `COVER_PROVER_TOKEN` | Required, at least 32 characters; the same value as the server's `COVER_PROVER_TOKEN`. |
| `OPENVM_PROVER_CONFIG` | Required: guest B's worker configuration (3 above). |
| `OPENVM_PROVER_BIN`, `OPENVM_PROVER_BIN_CUDA` | The CPU and CUDA workers, as for the compute guest (at least one). The CUDA one is used when `probe` finds a GPU. |
| `COVER_EXE_COMMIT` | Optional: the service refuses to start when the configuration is for another guest. |
| `COVER_PROVER_BIND_ADDR` | Default `127.0.0.1:13152`, which a container's published port cannot reach: set `0.0.0.0:13152` there (the runner image does not). Put TLS in front of any address a remote server uses: the server accepts only `https` URLs (or loopback), because they carry the token. |
| `COVER_JOBS_DIR` | Default `./cover-jobs`: the durable jobs and the worker's scratch files. Keep it across restarts. |
| `COVER_PROVE_TIMEOUT_SECS`, `COVER_MAX_REQUEST_BYTES` | 21600; 134217728 (a round of 65,536 leaves is about 40 MB). |

Both guests are proved on one machine by separate processes, which nothing here serializes: give the machine memory for the
compute guest's proof and guest B's together, or keep their rounds apart. The service reads the token before a request's body, takes at most two bodies at once and holds at most 16 jobs; deleting a job stops its
worker; a restart of the service stops a worker that the previous process left running (a pid file per job) and proves interrupted jobs again. The server deletes a job only after it has stored the seal, which the program's receipt verifier has accepted. On the CRISP server set
`COVER_PROVER_URL`, `COVER_PROVER_TOKEN` and `COVER_EXE_COMMIT`; the start is refused unless the service's worker and the
program's receipt verifier (`availReceiptVerifier().appExeCommit()`) carry that commitment.

## Server

The CRISP server runs Aztec rounds with `PROGRAM_KIND=aztec`. One instance serves one program: `E3_PROGRAM_ADDRESS` is the
`CRISPAztecProgram` and the server does not serve L1 CRISP rounds. The chain-agnostic seam is `extensions/core/remote-input`
(crate `crisp-remote-input`); the Aztec side is `extensions/aztec/ingest` (crate `crisp-aztec-ingest`); the integration is in
`server/src/server/{indexer/remote_input.rs,data_availability/remote_input.rs}`.

| Variable                        | Meaning                                                                                                   |
| ------------------------------- | --------------------------------------------------------------------------------------------------------- |
| `PROGRAM_KIND`                  | `crisp` (default), `aztec`, or `aztec-votes` (see below).                                                 |
| `E3_PROGRAM_ADDRESS`            | The `CRISPAztecProgram` (L1). It is the `verifyingContract` of the availability attestation.              |
| `AZTEC_NODE_URL`                | Aztec node JSON-RPC. Required.                                                                            |
| `AZTEC_CONTRACT_ADDRESS`        | The `CrispAztec` contract, 32 bytes hex. Required.                                                        |
| `AZTEC_ATTESTATION_TTL_SECONDS` | Validity of an attestation, counted from the later of the Aztec and the local clock. Default 900.         |
| `AZTEC_START_BLOCK`             | First Aztec block scanned for inputs. Unset scans from the first block.                                   |
| `STAGING_PASS_VK_PATH`          | Verification key of the staging pass circuit (`extensions/core/circuits/staging_pass/compiled/staging_pass.vk`). Required. |
| `STAGING_MAX_REQUESTS_PER_SLOT` | Staging passes one slot key may use per round: its ciphertext stagings, votes and masks together. Default 16. |
| `STAGING_ALLOW_MOCK_ROUNDS`     | Stage for rounds requested with `allowMockDocuments`. Default: only on a local chain (31337, 1337). A mock round's census is free to fill, so a public server leaves this off; a testnet server that serves mock rounds sets it to `true`. |
| `STAGING_ROUND_SHARE_PERCENT`   | The share of `DATA_AVAILABILITY_MAX_PENDING_BYTES` one round may fill with staged bytes, 1 to 100. Default 10. A round is also capped by its registrations times `STAGING_MAX_REQUESTS_PER_SLOT` times 1 MiB. |
| `STAGING_ROOT_GRACE_SECONDS`    | How long a census root stays acceptable after a newer one was first seen. Default 180; it must cover the time to prove a pass in the slowest client. 0 accepts only the newest root. |
| `STAGING_UNPROVEN_ROOT_TTL_SECONDS` | How long a root that only an unproven Aztec block shows stays acceptable after the last read that confirmed it. Default 300. |
| `STAGING_RELEASE_EXPIRED`       | Release uncast staged ciphertexts once their attestation expired, before their round ends. Default `false`: they stay until round cleanup, and the per-round quota bounds one round. Turn it on only with `AZTEC_NODE_URL` naming one node you operate (see Risks). |
| `STAGING_RELEASE_MARGIN_SECONDS` | With `STAGING_RELEASE_EXPIRED`: how long past its attestation's expiry an uncast staged ciphertext is kept, on the clock of the newest proven Aztec block the ingest read through. Default 3600. 0 releases at once. |
| `STAGING_VERIFY_PER_MINUTE`     | Staging passes verified per minute across all rounds. Default 600. Passes over the limit get 429 and are not spent. |
| `STAGING_VERIFY_PER_ROUND_PER_MINUTE` | The same for one round, so a flood aimed at one round leaves the others their share. Default 240. |
| `BB_BINARY_PATH`                | The Barretenberg CLI that verifies passes, `bb` 6.0.0 exactly (checked at startup). Default `bb` on the `PATH`; the Docker image ships it. |
| `BB_CRS_PATH`                   | `bb`'s reference-string directory. Unset: `~/.bb-crs`, which `bb` fills from the internet on first use. The Docker image ships it. |
| `PRIVATE_KEY`                   | Signs the attestations. The Aztec contract must be deployed with its public key (`GET /voting/remote-input/config`). |
| `FEE_TICKET_KEY`                | secp256k1 secret of the **fee ticket** signer (a key of its own, never `PRIVATE_KEY`; its public key is the `CrispFpc` policy's signer). Unset: the fee routes answer 503. On mainnet it lives only here, never in the ops tooling. Full reference: "Fee tickets" in `server/Readme.md`. |
| `FEE_FPC_ADDRESS`               | The `CrispFpc` that pays (32-byte Aztec address). |
| `FEE_L1_CHAIN_ID`, `FEE_ROLLUP_VERSION` | The L1 chain the Aztec network settles on and its rollup version: 11155111 / 679261766 (testnet), 1 / 2070860440 (mainnet). |
| `FEE_ROUND_BUDGET_FJ`, `FEE_DAILY_BUDGET_FJ` | Hard budgets of Fee Juice per round and per UTC day, decimal; each must cover one maximal ticket. |
| `FEE_RESERVED_SHARE_PERCENT`    | The part of a round budget kept for registrations only. Default 30. Registration tickets are also refused for a document already registered (checked on re-issue); `PROGRAM_KIND=aztec-votes` refuses `FEE_TICKET_KEY`: it cannot issue tickets. |
| `FEE_MAX_FEE_PER_L2_GAS`, `FEE_MAX_FEE_PER_DA_GAS` | Wei per unit of gas a ticket is counted at. Default: the policy's caps. |
| `FEE_REISSUES_PER_PASS`, `FEE_REISSUES_PER_IDENTIFIER` | Tickets beyond the first a staging pass tag (default 2) or a ZKPassport document (default 1) may get. |
| `FEE_INDEX_SLACK`               | Leaves a tree may gain between a ticket's issue and its use, which its gas limits cover. Default 32. |
| `FEE_CENSUS_COUNT_SLOT`, `FEE_INPUT_COUNT_SLOT` | Storage slots of `CrispAztec`'s `census_count` and `input_count`, read to size a ticket; they follow the deployed version's layout. |
| `FEE_VERIFY_SLOTS`              | Registration proofs verified at once. Default 4. |
| `FEE_TICKET_TTL_SECONDS`        | Ticket lifetime before rounding down to a 10-minute boundary. Default 1500. |
| `FEE_ZKPASSPORT_DOMAIN`, `FEE_ZKPASSPORT_REGISTRY`, `FEE_ZKPASSPORT_VALIDITY_SECONDS` | The deployment's ZKPassport domain (no registration tickets without it), registry (default: testnet's and mainnet's) and validity period (default 604800). |
| `FEE_ALLOW_MOCK_DOCUMENTS`      | Mock documents and cast tickets on rounds that accept them. Default `false`; refused at startup when `FEE_L1_CHAIN_ID=1`. |

The server relays no inputs in this mode (`POST /voting/broadcast` and `/rounds/request` return 400); outside local chains
`RELAY_MIN_BALANCE_ETH=0` satisfies the relay validation.

### `PROGRAM_KIND=aztec-votes`

The votes program has the same Aztec ingest (its input logs are identical), but its staging pass is `staging_pass_votes`: it proves
membership of a bound staging key, so `STAGING_PASS_VK_PATH` is `extensions/core/circuits/staging_pass_votes/compiled/staging_pass_votes.vk`,
and the roots a pass may name are read from the `STAGING_KEY_BOUND` logs (tag 6) of any block, not from the census. Inputs are still
read from proven blocks only. The server also serves `POST /voting/remote-input/enroll` (`server/Readme.md`), which relays the permissionless
L1 `enroll` so voters need no gas. `GET /voting/remote-input/config` answers `kind: "aztec-votes"`.

### Round life cycle

The server starts a round when the committee key is indexed (no census, no Merkle root). Every 5 seconds it reads the
`INPUT_COMMITTED` logs and pairs each with the bytes it staged; only blocks of a proven epoch are read (`toBlock = proven + 1`),
because the node drops the unproven blocks of an epoch that is never proven and reuses their numbers. An input whose bytes the
server never staged stops ingestion of that round. On `InputRootSubmitted(e3Id, inputRoot, numInputs)`, once it holds exactly
`numInputs` inputs, it rebuilds the tree, computes only if the root equals `inputRoot` and continues as an L1 CRISP round.

### Endpoints

`POST /voting/remote-input` (404 unless `PROGRAM_KIND=aztec`). `round_id` is the full Interfold E3 id (decimal), not the
contract's 96-bit round id.

The body is `{ round_id, slot, ciphertext, ciphertext_commitment, parent_index_plus_one, staging_pass: { proof, public_inputs } }`
(hex strings). It answers 400 when the staging pass is refused, the round is unknown, belongs to another program or has a closed input window, or
the ciphertext is empty, too large, or does not re-commit to `ciphertext_commitment`; 429 beyond the rate limit; 503 on an
infrastructure failure. It does **not** verify the ballot proof: Aztec does. The answer is `{ input_id, encrypted_vote_hash,
expires_at, signature (64 bytes r||s, low-s), signer }`: an EIP-712 signature over `InputAvailability(uint256 e3Id, bytes32 inputId,
uint64 expiresAt)` in the domain `("CRISP", "1", chainId, program)`, with the L1 program's `inputId`.

`GET /voting/remote-input/config` returns the program, chain and contract, the `signer` and `signer_public_key` (`x || y`, the key
the Aztec contract is deployed with) and `staging_max_requests`.

### Staging pass

The server attests availability before the `cast`, so without a gate anyone could fill its storage with bytes that are never cast,
and asking for the slot's signature would let it tell a vote from a mask. A pass (`extensions/core/circuits/staging_pass`, built by
the SDK's `buildStagingPass`) proves that **the sender holds the key of some slot registered in the round's census**, revealing
neither slot nor key. Its public inputs are `census_root`, `round_id`, `request_digest` (signed by the slot key, so a pass cannot
be replayed for other bytes), `max_requests` and a one-time `tag` of the slot public key and a counter `k < max_requests`. Every
staging, vote or mask, spends one tag; a mask is staged with the masker's own slot's pass.

The server checks the public inputs, `max_requests`, an acceptable `census_root` and a fresh `tag`, then the proof (`bb verify`). A
tag stays spent when the request is refused for what the caller sent. Census roots come from the `MEMBER_REGISTERED` logs.
Tags are unlinkable to slots only while the slot public key stays unpublished; the pass limits a key, not a person.

What a client does with a refusal (`stageWithNextPass`, used by `buildCast` for both circuits) depends on whether the pass was spent:

| Refusal (`POST /voting/remote-input`) | Status | Spent? | The client |
| --- | --- | --- | --- |
| `The staging pass names a census root this round has not had` | 400 | no | **Resends the same pass** every 5 s for 3 minutes: the server has not read that registration yet. |
| `The staging pass names a census root this round has superseded; prove against the newest census` | 400 | no | **Re-proves** the pass against a fresh census (`refreshStagingCensus`) with the **same counter**, at most 3 times; the ballot is not rebuilt. |
| `The staging pass was already used` | 400 | yes | **Re-proves** with the **next counter**. |
| `This round is receiving too many staging passes, try again shortly` or `The server is checking too many staging passes, try again shortly` | 429 | no | **Resends the same pass** after a pause of 5 s that doubles to 60 s, for 5 minutes; no new counter. |
| `The availability service is temporarily unavailable` | 503 | no, except when the server's own storage fails while recording the tag (the client then gets 'already used' and takes the next counter) | **Reports it.** This is the answer to any server-side failure, including a round at its share of the staging storage (`the staged inputs of this round are at its quota of N bytes`) or at what its registrations could stage (`...at what its registrations could stage, N bytes`); the server log names which. The share and census checks run before the tag is taken and the proof verified, so the pass is not spent. |
| Any other (`...proof is invalid`, `...not made for this request`, ...) | 400 | the caller's | Reports it. |

**Which roots are accepted.** The root a pass names says how large the sender's census was, so a sender with a stale view, or one
that stages right after registering, would stand out from the others by the root it names. The server therefore accepts the round's
newest root, and an older one only for `STAGING_ROOT_GRACE_SECONDS` after it first saw a newer one (an honest sender that proved
against the previous root while another member registered still passes). The history of a round the server reads for the first time,
for instance after a restart, is not accepted: only its newest root is. Roots that only unproven Aztec blocks show are kept apart,
lapse after `STAGING_UNPROVEN_ROOT_TTL_SECONDS` without a read that confirms them, and become permanent once a proven block shows
them. Clients must prove against the newest census, and a client that stages for a small census still tells the server that the
census is small.

**Rationing.** A junk proof of the right length costs one `bb verify` and needs only public data, so verifications are counted
before they run: `STAGING_VERIFY_PER_MINUTE` overall and `STAGING_VERIFY_PER_ROUND_PER_MINUTE` per round. A request over a limit
gets 429, spends nothing and can be sent again. Rounds that accept mock documents are refused (`STAGING_ALLOW_MOCK_ROUNDS`).

The `INPUT_COMMITTED` log layout is in `contracts/README.md`; its first field is the tag and must stay the literal `1`. The ingest
is built with `INTERFOLD_ADDRESS` and maps each log's 96-bit `round_id` to the full `e3Id`.

### Risks to know

- **Staged bytes are not ballot-backed**: a registered slot can stage up to `STAGING_MAX_REQUESTS_PER_SLOT` ciphertexts that are
  never cast. They are bounded by `DATA_AVAILABILITY_MAX_PENDING_BYTES` overall and `STAGING_ROUND_SHARE_PERCENT` of it per
  round (and no more than the round's registrations could stage), and with `STAGING_RELEASE_EXPIRED` on also by time: bytes whose
  attestation expired before the newest proven Aztec block, and that no accepted input uses, are released by the ingest loop; the
  rest, and all of them by default, stay until the round ends. The
  server keeps running byte counters, so a request reads two numbers rather than the store. Accounts can still request rounds
  directly on Interfold, and each costs a registration per staged key: the program contracts, not the server, decide who may open
  a round, and a server that does not trust that sets `STAGING_ALLOW_MOCK_ROUNDS=false` (the default off a local chain).
- **Releasing expired staged bytes is opt-in** (`STAGING_RELEASE_EXPIRED`, default off). The release deletes bytes on the strength
  of the timestamp of the newest proven Aztec block, and is safe only if the logs the ingest read cover that block. The ingest reads
  the proven tip, the logs and that timestamp in separate calls, and a load-balanced `AZTEC_NODE_URL` (a public provider) can answer
  them from backends at different heights, so coverage is not guaranteed there. The sweep has defences (the clock of a page is for
  the block its logs were asked up to, a pass counts as read only through the oldest page, the clock never goes backward, and bytes
  stay `STAGING_RELEASE_MARGIN_SECONDS` past their expiry), but none of them proves coverage. Turn it on only with `AZTEC_NODE_URL`
  naming one node you operate, or sticky routing to one, and after checking on it that `node_getPublicLogsByTags` with
  `toBlock = proven + 1` returns the logs through the proven tip (`node_getChainTips`), also while the node syncs. Off, staged bytes
  stay until their round ends and `STAGING_ROUND_SHARE_PERCENT` bounds what one round can hold.
- **Avail posting costs and limits.** One signer posts one ciphertext at a time and waits for Avail finality, so a round needs a
  pool (`AVAIL_SEEDS`, plus `AVAIL_SEED`) sized to its leaves; every post is paid from those accounts, including masks and
  superseded re-votes, because they are leaves too. Posting starts from `INPUT_COMMITTED` logs in blocks that are not proven yet,
  so an input in a block that is later dropped is paid for and unused. A post is recorded as an intent before it is sent and as
  coordinates right after, keyed by content hash. A crash between Avail accepting a call and the coordinates reaching the
  database can pay for one ciphertext twice, and a post that errors after Avail accepted it is retried. A failed post waits 30 s, doubling to 30 minutes; a failure before the
  submission (an unreachable endpoint, a refusal, an unfunded signer) costs nothing and never goes past that. From 8 failures at or
  after the submission (or a process that stopped during the call) a post is retried only every 6 hours, plus once after each
  process start, with one error alert per round and pass, so that an Avail stall cannot drain the signers (signer 0 also pays for
  the round's output); restarting the server after fixing the cause retries it at once. A server that lacks the
  bytes of an accepted input (another server's attestation made it) cannot post it, and the round is then held. The mock backend
  posts nothing and holds nothing back. Posting is not an L1 check: whether the program refuses a tally without it is decided
  by the program, not by this server.
- **One signer.** The attestation key is the server's `PRIVATE_KEY`. Rotating it requires a new Aztec deployment, and two servers
  cannot both serve one Aztec round.
- **Chain clocks.** `expires_at` is compared with the Aztec block time, which lags the wall clock on an idle chain; the server uses
  the later of the two before adding the TTL.

### Tests

```sh
cargo test -p crisp-remote-input -p crisp-aztec-ingest
cargo test -p crisp
scripts/check-staging-pass-artifacts.sh   # needs nargo 1.0.0-rc.3 and bb 6.0.0; CI runs it
```

The check rebuilds both staging pass circuits and fails when `compiled/*.vk` or the bytecode and ABI of `compiled/*.json` differ
from what the source produces (nargo's `hash` field depends on the build environment and is ignored).
