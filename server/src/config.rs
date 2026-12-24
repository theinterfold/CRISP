// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use std::path::Path;
use std::sync::LazyLock;

use alloy::primitives::{
    utils::{ParseUnits, Unit},
    Address, U256,
};
use alloy::providers::Provider;
use config::{Config as ConfigManager, ConfigError, Environment};
use e3_fhe_params::{BfvPreset, BfvProfile};
use log::warn;
use serde::Deserialize;

use crate::server::rpc;

/// Default for `AVAIL_PROOF_LEAD_SECONDS`: the Avail finalization window.
const AVAIL_FINALIZATION_WINDOW_SECONDS: u64 = 10_800;

/// The program an instance serves. The kinds differ in where inputs live and so in how a round is
/// computed (see `remote_input`).
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ProgramKind {
    #[default]
    Crisp,
    Aztec,
    /// A `CRISPAztecVotesProgram`: the Aztec ingest of `aztec`, with token-weighted slots that
    /// `POST /voting/remote-input/enroll` bridges from L1.
    #[serde(rename = "aztec-votes")]
    AztecVotes,
    /// A `CRISPAztecListProgram`: the Aztec ingest of `aztec`, with a fixed voter list whose root comes
    /// with the round.
    #[serde(rename = "aztec-list")]
    AztecList,
    /// A `CRISPAztecGatedProgram`: the Aztec ingest of `aztec`, with the contracts a round names deciding
    /// who may register.
    #[serde(rename = "aztec-gated")]
    AztecGated,
}

// Do not derive `Debug`: this structure owns private keys and other secrets.
#[derive(Deserialize)]
pub struct Config {
    pub program_server_url: String,
    /// Answer 404 to `POST /state/add-result` when it arrives through the reverse proxy (a request
    /// with `X-Forwarded-For` or `Forwarded`), so that only the program server on the tunnel
    /// (loopback, no proxy) reaches it: the callback is unauthenticated. Default true. Set false only
    /// when the program server calls back through the public URL (`INTERFOLD_SERVER_URL` is the
    /// proxy's), where the handler's own L1 check of the proof is what makes the call safe.
    #[serde(default = "default_true")]
    pub callback_loopback_only: bool,
    /// How long the one request that hands a round's inputs to the program server may take, upload
    /// included. A round of 3,000 secure-8192 inputs is about 2 GiB of JSON (`server/Readme.md`).
    #[serde(default = "default_program_server_timeout_seconds")]
    pub program_server_timeout_seconds: u64,
    /// The largest compute request this server sends. Must not exceed what the program server
    /// accepts: `OPENVM_MAX_REQUEST_BYTES` of `program-runner openvm` (128 MiB when unset, which is
    /// 182 secure-8192 inputs). A round that does not fit is not sent, and raises an alert, instead of
    /// failing after the vote.
    #[serde(default = "default_program_server_max_request_bytes")]
    pub program_server_max_request_bytes: u64,
    pub interfold_server_url: String,
    pub private_key: String,
    pub http_rpc_url: String,
    pub ws_rpc_url: String,
    pub interfold_address: String,
    pub e3_program_address: String,
    pub ciphernode_registry_address: String,
    pub fee_token_address: String,
    /// Eligibility token for CRISP rounds (`MockVotingToken` on localhost); the CLI falls back to
    /// `deployed_contracts.json` when it is unset.
    #[serde(default)]
    pub crisp_voting_token: Option<String>,
    pub chain_id: u64,
    /// `mock` (local chains, or Sepolia with `allow_sepolia_mock_data_availability`) or `avail`.
    /// Defaults by chain.
    #[serde(default)]
    pub data_availability_mode: Option<String>,
    /// Acknowledge mock data availability on Sepolia: ciphertexts live only in this server's
    /// database, and the program checks their hash without an Avail proof.
    #[serde(default)]
    pub allow_sepolia_mock_data_availability: bool,
    #[serde(default)]
    pub avail_rpc_url: Option<String>,
    #[serde(default)]
    pub avail_bridge_api_url: Option<String>,
    #[serde(default)]
    pub avail_app_id: Option<u32>,
    /// Minimum time that must remain before the Ethereum input deadline when an Avail
    /// publication starts. VectorX range proofs are asynchronous, so production must configure
    /// enough headroom for its bridge cadence.
    #[serde(default)]
    pub avail_proof_lead_seconds: Option<u64>,
    /// Avail signer URI.
    #[serde(default)]
    pub avail_seed: Option<String>,
    /// Further Avail signer URIs, comma-separated. Each is its own funded account, so inputs are
    /// posted in parallel instead of one at a time through finality. `AVAIL_SEED` stays valid and
    /// is the first signer when both are set.
    #[serde(default)]
    pub avail_seeds: Option<String>,
    /// With a remote program, the server holds the computation of a round until every accepted
    /// input is posted to Avail. When the time left to the compute deadline no longer covers
    /// `AVAIL_PROOF_LEAD_SECONDS` plus `AVAIL_GATE_COMPUTE_MARGIN_SECONDS`, it raises an error
    /// alert and, with this set, stops holding. Off by default: a program that refuses a tally
    /// without every post (the L1 check) loses the round either way, and releasing only makes sense
    /// for one that does not.
    #[serde(default)]
    pub avail_gate_release_at_deadline: bool,
    /// What the computation needs after the posts, on top of `AVAIL_PROOF_LEAD_SECONDS`: the FHE
    /// sum and the proof. Default 7200.
    #[serde(default)]
    pub avail_gate_compute_margin_seconds: Option<u64>,
    /// Re-post the leaves that sit in the sparsest VectorX ranges of a round once its range count
    /// reaches the critical alert level, so that fewer ranges remain (at most 1,024 are accepted).
    /// Each re-post pays an Avail fee again, so it is off by default.
    #[serde(default)]
    pub avail_consolidate_ranges: bool,
    /// The OpenVM worker that proves the availability guest ("guest B") of a program that enforces
    /// Avail availability on L1 (`availImageId() != 0`); the same binary and interface as the
    /// compute guest's (`interfold-openvm-prover prove`). Optional: without it the cover waits for a seal
    /// submitted to `POST /availability/cover-seal/{e3_id}` (proved by `scripts/prove-cover.sh`).
    #[serde(default)]
    pub cover_prover_bin: Option<String>,
    /// A CUDA build of the worker, used when `probe` finds a working GPU. Optional.
    #[serde(default)]
    pub cover_prover_bin_cuda: Option<String>,
    /// The worker configuration of guest B (`write-config` output, absolute paths).
    #[serde(default)]
    pub cover_prover_config: Option<String>,
    /// The execution commitment of guest B that this release pins (`0x` and 64 hex digits). The
    /// worker configuration and the program's receipt verifier must both carry it.
    #[serde(default)]
    pub cover_exe_commit: Option<String>,
    /// How long one proof of guest B may take. Six hours when unset.
    #[serde(default)]
    pub cover_prove_timeout_secs: Option<u64>,
    /// Alert thresholds for the ranges a round's availability cover names, as percentages of the
    /// 1,024 L1 allows: `warning,critical,page`. `50,80,100` when unset.
    #[serde(default)]
    pub avail_range_alert_percent: Option<String>,
    /// Maximum bytes the service accepts for unfinished availability jobs.
    #[serde(default = "default_da_pending_bytes")]
    pub data_availability_max_pending_bytes: u64,
    /// Bytes this server keeps for the aggregate ciphertexts of other E3 programs on the same
    /// Interfold. Their servers upload them to `PUT /availability/objects/{hash}`, so ciphernodes
    /// that read this server in `mock_http` mode can fetch them. Mock data availability only;
    /// zero (the default) turns the upload route off.
    #[serde(default)]
    pub external_outputs_max_bytes: u64,
    /// Base URL of another CRISP server's availability route, for example
    /// `https://private-crisp.theinterfold.com/availability`. When set, this server uploads each
    /// aggregate ciphertext it publishes to `PUT {url}/objects/{hash}?e3_id={id}`, so ciphernodes
    /// that read that server in `mock_http` mode can fetch it. Mock data availability only; absent
    /// (the default) uploads nothing.
    #[serde(default)]
    pub external_output_upload_url: Option<String>,
    /// Shared secret for the round-scheduler endpoint. Absent disables the endpoint.
    #[serde(default)]
    pub cron_api_key: Option<String>,
    // E3 parameters
    /// The registry index of the BFV parameter set new rounds use. See `e3_profile`.
    pub e3_param_set: u8,
    pub e3_committee_size: u8, // 0=Minimum, 1=Micro, 2=Small
    pub e3_duration: u64,
    /// Time allowed for the E3 request transaction to be mined before voting can start.
    #[serde(default = "default_voting_start_buffer_seconds")]
    pub voting_start_buffer_seconds: u64,
    pub e3_compute_provider_name: String,
    pub e3_compute_provider_parallel: bool,
    pub e3_compute_provider_batch_size: u32,
    /// Optional on localhost and on deployments that do not use Etherscan-backed holder lookup.
    #[serde(default)]
    pub etherscan_api_key: String,
    /// Where to read the IPFS census a requester committed to; the CID is appended.
    #[serde(default = "default_ipfs_gateway")]
    pub ipfs_gateway: String,
    /// Block to start indexing from on a fresh database; absent starts at the chain head. A
    /// stored cursor wins on restart.
    #[serde(default)]
    pub index_start_block: Option<u64>,
    /// `eth_getLogs` window for backfill. Lower it if the provider rejects the range.
    #[serde(default)]
    pub index_chunk_size: Option<u64>,
    /// Comma-separated contract addresses the `/chain/*` routes serve. Empty denies every
    /// request: a misconfigured deployment fails closed instead of becoming an open RPC endpoint.
    #[serde(default)]
    pub index_contracts: Option<String>,
    /// Whether to believe `Forwarded` / `X-Forwarded-For` when identifying a caller.
    ///
    /// Off by default: actix takes the header at face value, so without a proxy that overwrites
    /// it a caller can mint a fresh identity per request and the per-caller rate windows bound
    /// nothing. Set it only when every request passes through such a proxy; behind one it must
    /// be set, or every caller shares the proxy's address and one window.
    #[serde(default)]
    pub trust_proxy_headers: bool,

    /// Comma-separated subset of `INDEX_CONTRACTS` whose logs are indexed into the store.
    ///
    /// Serving `eth_call` for a contract is cheap, retaining every log is not: list only the
    /// contracts whose event history clients read. Other contracts stay readable and their log
    /// queries go upstream. Empty means no log indexing; correctness is unaffected.
    #[serde(default)]
    pub index_log_contracts: Option<String>,

    /// Relay input commitments on Ethereum mainnet. Off by default; other chains always relay.
    #[serde(default)]
    pub mainnet_relay: bool,
    /// Relayed input commitments per voting slot per round. Zero turns the relay off.
    #[serde(default = "default_relay_max_inputs_per_slot")]
    pub relay_max_inputs_per_slot: u32,
    /// Relayed input commitments per round. Absent means no limit; zero turns the relay off.
    #[serde(default)]
    pub relay_max_inputs_per_round: Option<u32>,
    /// Stop relaying while the server key holds less than this ETH amount, so that the key keeps
    /// funds for `finalizeInput`. Absent or zero means no floor; `validate_relay` limits both.
    #[serde(default)]
    pub relay_min_balance_eth: Option<String>,

    /// What `E3_PROGRAM_ADDRESS` is: `crisp` (the L1 `CRISPProgram`, the default), `aztec` (a
    /// `CRISPAztecProgram`, whose inputs live on Aztec), `aztec-votes` (a
    /// `CRISPAztecVotesProgram`), `aztec-list` (a `CRISPAztecListProgram`) or `aztec-gated` (a
    /// `CRISPAztecGatedProgram`). One instance serves one program.
    #[serde(default)]
    pub program_kind: ProgramKind,
    /// The Aztec node whose public logs list the inputs. Required for `PROGRAM_KIND=aztec`.
    #[serde(default)]
    pub aztec_node_url: Option<String>,
    /// The Aztec node URL that `GET /voting/remote-input/config` tells clients to use, when one may
    /// be public. `AZTEC_NODE_URL` itself is the server's own, often a paid plan with its key in
    /// the URL, and is never served. Unset: the route names no node and clients use their own.
    #[serde(default)]
    pub aztec_public_node_url: Option<String>,
    /// Seconds a remote round may sit in `Computing` or `PublishingCiphertext` with no output
    /// from the program server before the computation is requested again (the callback is
    /// idempotent, and a proof that failed or whose callback was lost would otherwise wait for a
    /// restart). Default 30 h. It must exceed the prover's `OPENVM_PROVE_TIMEOUT_SECS` (24 h by
    /// default): a proof still within its budget would be proved twice. `0` never retries.
    #[serde(default = "default_compute_retry_seconds")]
    pub compute_retry_seconds: u64,
    /// The `CrispAztec` contract on Aztec, as a 32-byte hex address. Required for
    /// `PROGRAM_KIND=aztec`.
    #[serde(default)]
    pub aztec_contract_address: Option<String>,
    /// How long an input availability attestation stays valid, counted from the Aztec chain's
    /// latest block. It must outlast proving a ballot and its inclusion on Aztec.
    #[serde(default = "default_aztec_attestation_ttl_seconds")]
    pub aztec_attestation_ttl_seconds: u64,
    /// The first Aztec block that can hold a log of the contract. Absent starts at the first block.
    #[serde(default)]
    pub aztec_start_block: Option<u64>,
    /// How many staging passes one slot key may use per round (`PROGRAM_KIND=aztec`). Each
    /// `POST /voting/remote-input`, vote or mask, spends one, so a slot stages at most this many
    /// ciphertexts a round. The pass circuit takes it as a public input and the SDK proves
    /// against the value of `GET /voting/remote-input/config`.
    #[serde(default = "default_staging_max_requests_per_slot")]
    pub staging_max_requests_per_slot: u32,
    /// The verification key of the `staging_pass` circuit (`extensions/core/circuits/staging_pass/
    /// compiled/staging_pass.vk`). Required for `PROGRAM_KIND=aztec`.
    #[serde(default)]
    pub staging_pass_vk_path: Option<String>,
    /// The Barretenberg CLI that verifies staging passes. Must be the version that made the key
    /// (6.0.0); the Docker image ships it.
    #[serde(default = "default_bb_binary_path")]
    pub bb_binary_path: String,
    /// The directory of `bb`'s reference string. Absent: `bb` uses `~/.bb-crs` and downloads what
    /// it lacks on its first verification. The Docker image ships it, so the server needs no
    /// network and no writable home to verify a pass.
    #[serde(default)]
    pub bb_crs_path: Option<String>,
    /// Whether to stage ciphertexts of rounds that accept mock documents (`allowMockDocuments`, a
    /// custom parameter of `CRISPAztecProgram`). Any account can request such a round, and its
    /// census costs nothing, so staging for it hands out storage to anyone. Absent: only on a
    /// local chain (`staging_allows_mock_rounds`).
    #[serde(default)]
    pub staging_allow_mock_rounds: Option<bool>,
    /// The Aztec addresses, comma-separated, of gates that limit how many voters a round can have.
    /// With `PROGRAM_KIND=aztec-gated`, a round that names none of them is treated like one that
    /// accepts mock documents: a gate of the requester's own may let anyone in.
    #[serde(default)]
    pub staging_gates: Option<String>,
    /// The share of `DATA_AVAILABILITY_MAX_PENDING_BYTES`, in percent, that one round may fill
    /// with staged ciphertexts. The staged bytes of all rounds share that one allowance, so a
    /// round that could fill all of it would stop every other round from staging.
    #[serde(default = "default_staging_round_share_percent")]
    pub staging_round_share_percent: u8,
    /// How long a census root stays acceptable after a newer one was seen. A pass names the root
    /// it was proved against, which tells the server how large the sender's census was, so only the
    /// newest root is accepted outright: every honest sender then names the same one. The grace
    /// covers a sender that proved against the previous root while another member registered; it
    /// must exceed the time to prove a pass in the slowest client.
    #[serde(default = "default_staging_root_grace_seconds")]
    pub staging_root_grace_seconds: u64,
    /// How long a census root that only an unproven Aztec block shows stays acceptable after the
    /// last read of that block. The node drops the blocks of an epoch that is never proven, and a
    /// registration in one must not stay a valid root for good.
    #[serde(default = "default_staging_unproven_root_ttl_seconds")]
    pub staging_unproven_root_ttl_seconds: u64,
    /// Release staged ciphertexts that no accepted input uses once their attestation has expired,
    /// instead of keeping them until their round ends. Off by default. The release trusts that the
    /// logs the ingest read cover the proven block whose timestamp it compares with the expiry,
    /// which holds for `AZTEC_NODE_URL` naming ONE node you operate (or sticky routing to one), and
    /// is not verified for a load-balanced public provider. Before turning it on, check on that node
    /// that `node_getPublicLogsByTags` with `toBlock = proven + 1` covers the proven tip, also while
    /// the node syncs. Off, the per-round quota is what bounds the bytes of one round.
    #[serde(default)]
    pub staging_release_expired: bool,
    /// With `STAGING_RELEASE_EXPIRED`: how long after its attestation expired a staged ciphertext that no accepted input uses is
    /// kept, counted on the clock of the newest proven Aztec block the ingest read through. The
    /// clock comes from calls that a load-balanced `AZTEC_NODE_URL` can answer from backends at
    /// different heights, so a backend that lags on the logs must not be able to hide an accepted
    /// input behind an expiry: this margin is the lag it takes to be hidden. 0 releases at once.
    #[serde(default = "default_staging_release_margin_seconds")]
    pub staging_release_margin_seconds: u64,
    /// Staging passes verified per minute across all rounds. A verification (`bb verify`) takes a
    /// processor for a moment and needs only public data to force, so it is rationed before it runs.
    #[serde(default = "default_staging_verify_per_minute")]
    pub staging_verify_per_minute: u32,
    /// Staging passes verified per minute for one round, so a flood aimed at one round leaves the
    /// others their share of `STAGING_VERIFY_PER_MINUTE`.
    #[serde(default = "default_staging_verify_per_round_per_minute")]
    pub staging_verify_per_round_per_minute: u32,

    // The fee ticket issuer (`server::fee_ticket`, `POST /voting/remote-input/fee-ticket`). It is off
    // without `FEE_TICKET_KEY`, and with it every setting without a default is required. Not to be
    // confused with `FEE_TOKEN_ADDRESS`, the Interfold fee token.
    /// The secp256k1 secret key that signs fee tickets: the public key in the policy of `CrispFpc`.
    /// Never the `PRIVATE_KEY` that signs input attestations.
    #[serde(default)]
    pub fee_ticket_key: Option<String>,
    /// The `CrispFpc` that pays, a 32-byte Aztec address.
    #[serde(default)]
    pub fee_fpc_address: Option<String>,
    /// The L1 chain the Aztec network settles on (`node.getChainId()`): 11155111 for the testnet.
    #[serde(default)]
    pub fee_l1_chain_id: Option<u64>,
    /// The rollup version of the Aztec network (`node.getVersion()`).
    #[serde(default)]
    pub fee_rollup_version: Option<u64>,
    /// How long a ticket lives, from issue to expiry, before the expiry is rounded down to a
    /// 10-minute boundary: at least ten minutes plus the time to prove.
    #[serde(default = "default_fee_ticket_ttl_seconds")]
    pub fee_ticket_ttl_seconds: u64,
    /// The most Fee Juice the tickets of one round may cost, a decimal number of whole units
    /// (`300`, `12.5`). Required. Each ticket counts what it can cost at its limits and the
    /// policy's fee caps.
    #[serde(default)]
    pub fee_round_budget_fj: Option<String>,
    /// The most Fee Juice the tickets of one UTC day may cost, across rounds. Required.
    #[serde(default)]
    pub fee_daily_budget_fj: Option<String>,
    /// The share of a round's budget that no cast may use: it is kept for registrations alone.
    #[serde(default = "default_fee_reserved_share_percent")]
    pub fee_reserved_share_percent: u8,
    /// Prices (wei per unit of gas) to count a ticket at, instead of the fee payer's policy's caps.
    #[serde(default)]
    pub fee_max_fee_per_l2_gas: Option<String>,
    #[serde(default)]
    pub fee_max_fee_per_da_gas: Option<String>,
    /// Whether registration tickets go to mock documents of rounds that accept them. Never on mainnet.
    #[serde(default)]
    pub fee_allow_mock_documents: bool,
    /// Tickets a staging pass tag may have after its first, each once the last one expired and while
    /// the input it staged is not committed.
    #[serde(default = "default_fee_reissues_per_pass")]
    pub fee_reissues_per_pass: u32,
    /// Tickets a document may have after its first in a round, each once the last one expired.
    #[serde(default = "default_fee_reissues_per_identifier")]
    pub fee_reissues_per_identifier: u32,
    /// How many leaves a tree may gain between a ticket's issue and its use, which the gas limits cover.
    #[serde(default = "default_fee_index_slack")]
    pub fee_index_slack: u32,
    /// The storage slots of `CrispAztec`'s `census_count` and `input_count` (maps of the round id to a
    /// `u32`), which the issuer reads to size a ticket. They follow the layout of the deployed
    /// contract version (`STORAGE_LAYOUT_CrispAztec` of its compiled artifact), which a new version may
    /// move: the defaults are those of `contracts/crisp_aztec` as it stands.
    #[serde(default = "default_fee_census_count_slot")]
    pub fee_census_count_slot: u64,
    #[serde(default = "default_fee_input_count_slot")]
    pub fee_input_count_slot: u64,
    /// A round to check the count slots against at startup: it must have leaves in its trees, and the
    /// server refuses to start if the node's counts and its own index of it disagree. Unset, the newest
    /// round with leaves is used once the index has it, and a disagreement suspends the issuance.
    #[serde(default)]
    pub fee_selfcheck_e3_id: Option<String>,
    /// Registration proofs verified at once.
    #[serde(default = "default_fee_verify_slots")]
    pub fee_verify_slots: usize,
    /// The ZKPassport domain of the deployment: its hostname, or the 0x hash that `CrispAztec`
    /// holds. Without it the issuer gives no registration tickets.
    #[serde(default)]
    pub fee_zkpassport_domain: Option<String>,
    /// ZKPassport's registry on this Aztec network, a 32-byte address. Defaults to the testnet's and
    /// mainnet's.
    #[serde(default)]
    pub fee_zkpassport_registry: Option<String>,
    /// The age beyond which a registration proof is refused: `CrispAztec`'s validity period.
    #[serde(default = "default_fee_zkpassport_validity_seconds")]
    pub fee_zkpassport_validity_seconds: u64,
}

impl Config {
    pub fn data_availability_mode(&self) -> String {
        self.data_availability_mode.clone().unwrap_or_else(|| {
            if self.is_local_chain() {
                "mock"
            } else {
                "avail"
            }
            .to_owned()
        })
    }

    /// Whether `CHAIN_ID` is a local development chain.
    pub fn is_local_chain(&self) -> bool {
        is_local_chain_id(self.chain_id)
    }

    /// Whether this instance serves rounds whose inputs live on Aztec (any kind but `crisp`).
    pub fn is_aztec(&self) -> bool {
        self.program_kind != ProgramKind::Crisp
    }

    /// Whether this instance serves the token-weighted Aztec program, whose slots are enrolled
    /// from L1.
    pub fn is_aztec_votes(&self) -> bool {
        self.program_kind == ProgramKind::AztecVotes
    }

    /// Whether this instance stages ciphertexts of rounds that accept mock documents:
    /// `STAGING_ALLOW_MOCK_ROUNDS`, which is on by default only on a local chain.
    pub fn staging_allows_mock_rounds(&self) -> bool {
        self.staging_allow_mock_rounds
            .unwrap_or_else(|| self.is_local_chain())
    }

    /// The gates of `STAGING_GATES`. `from_env` refuses a malformed one.
    pub fn trusted_gates(&self) -> Result<Vec<alloy::primitives::B256>, ConfigError> {
        self.staging_gates
            .iter()
            .flat_map(|list| list.split(','))
            .map(str::trim)
            .filter(|gate| !gate.is_empty())
            .map(|gate| {
                gate.parse()
                    .map_err(|_| invalid("STAGING_GATES must be 32-byte hex addresses"))
            })
            .collect()
    }

    /// The `CrispAztec` contract address of an Aztec instance. `from_env` refuses a missing or
    /// malformed one.
    pub fn aztec_contract(&self) -> Result<alloy::primitives::B256, ConfigError> {
        self.aztec_contract_address
            .as_deref()
            .ok_or_else(|| invalid("AZTEC_CONTRACT_ADDRESS is required for PROGRAM_KIND=aztec"))?
            .trim()
            .parse()
            .map_err(|_| invalid("AZTEC_CONTRACT_ADDRESS must be a 32-byte hex address"))
    }

    fn validate_program(&self) -> Result<(), ConfigError> {
        if !self.is_aztec() {
            return Ok(());
        }
        if self
            .aztec_node_url
            .as_deref()
            .is_none_or(|url| url.trim().is_empty())
        {
            return Err(invalid("AZTEC_NODE_URL is required for PROGRAM_KIND=aztec"));
        }
        self.aztec_contract()?;
        self.trusted_gates()?;
        if self
            .staging_pass_vk_path
            .as_deref()
            .is_none_or(|path| path.trim().is_empty())
        {
            return Err(invalid(
                "STAGING_PASS_VK_PATH is required for PROGRAM_KIND=aztec",
            ));
        }
        if self.staging_max_requests_per_slot == 0 {
            return Err(invalid(
                "STAGING_MAX_REQUESTS_PER_SLOT must be greater than zero",
            ));
        }
        if self.aztec_attestation_ttl_seconds == 0 {
            return Err(invalid(
                "AZTEC_ATTESTATION_TTL_SECONDS must be greater than zero",
            ));
        }
        if !(1..=100).contains(&self.staging_round_share_percent) {
            return Err(invalid(
                "STAGING_ROUND_SHARE_PERCENT must be between 1 and 100",
            ));
        }
        if self.staging_unproven_root_ttl_seconds == 0 {
            return Err(invalid(
                "STAGING_UNPROVEN_ROOT_TTL_SECONDS must be greater than zero",
            ));
        }
        if self.staging_verify_per_minute == 0 || self.staging_verify_per_round_per_minute == 0 {
            return Err(invalid(
                "STAGING_VERIFY_PER_MINUTE and STAGING_VERIFY_PER_ROUND_PER_MINUTE must be greater than zero",
            ));
        }
        Ok(())
    }

    /// The Avail signer URIs: `AVAIL_SEED` first, then each of `AVAIL_SEEDS` that differs.
    pub fn avail_signer_seeds(&self) -> Vec<String> {
        let mut seeds: Vec<String> = Vec::new();
        for seed in self
            .avail_seed
            .iter()
            .map(String::as_str)
            .chain(self.avail_seeds.iter().flat_map(|list| list.split(',')))
        {
            let seed = seed.trim();
            if !seed.is_empty() && !seeds.iter().any(|held| held == seed) {
                seeds.push(seed.to_owned());
            }
        }
        seeds
    }

    /// `AVAIL_GATE_COMPUTE_MARGIN_SECONDS`, or two hours.
    pub fn avail_gate_compute_margin(&self) -> u64 {
        self.avail_gate_compute_margin_seconds.unwrap_or(7_200)
    }

    /// `AVAIL_RANGE_ALERT_PERCENT`: the percentages of the range cap at which the cover's range
    /// count warns, turns critical and pages.
    pub fn avail_range_alert_percents(&self) -> Result<[u64; 3], ConfigError> {
        parse_range_alert_percents(
            self.avail_range_alert_percent
                .as_deref()
                .unwrap_or("50,80,100"),
        )
    }

    /// `AVAIL_PROOF_LEAD_SECONDS`, or the Avail finalization window when it is unset.
    pub fn avail_proof_lead(&self) -> u64 {
        self.avail_proof_lead_seconds
            .unwrap_or(AVAIL_FINALIZATION_WINDOW_SECONDS)
    }

    /// The `INDEX_CONTRACTS` read allowlist. `from_env` refuses a malformed entry.
    pub fn index_contracts(&self) -> Vec<Address> {
        parse_addresses("INDEX_CONTRACTS", self.index_contracts.as_deref()).unwrap_or_default()
    }

    /// The `INDEX_LOG_CONTRACTS` log-index list. `from_env` refuses a malformed entry.
    pub fn index_log_contracts(&self) -> Vec<Address> {
        parse_addresses("INDEX_LOG_CONTRACTS", self.index_log_contracts.as_deref())
            .unwrap_or_default()
    }

    /// Base URL for outbound HTTP clients (program-server webhooks, CLI, cron). `0.0.0.0` and
    /// `::` are bind addresses only; connecting to them fails (for example `EADDRNOTAVAIL` on
    /// macOS).
    pub fn interfold_server_url_for_clients(&self) -> String {
        self.interfold_server_url
            .replace("0.0.0.0", "127.0.0.1")
            .replace("[::]", "[::1]")
    }

    pub fn from_env() -> Result<Self, ConfigError> {
        let server_env_path = Path::new("server/.env");
        let loaded = if server_env_path.exists() {
            dotenvy::from_path(server_env_path)
        } else {
            dotenvy::dotenv().map(drop)
        };
        if let Err(e) = loaded {
            if !e.not_found() {
                warn!("Ignoring a malformed .env file: {e}");
            }
        }

        let config: Self = ConfigManager::builder()
            // Example files leave optional settings blank: a blank value is unset, not an empty
            // string to deserialize as a number.
            .add_source(Environment::default().ignore_empty(true))
            .build()?
            .try_deserialize()?;
        Self::validate_e3_param_set(config.chain_id, config.e3_param_set)?;
        if config.e3_committee_size > 2 {
            return Err(invalid(format!(
                "E3_COMMITTEE_SIZE must be 0 (Minimum), 1 (Micro) or 2 (Small), got {}",
                config.e3_committee_size
            )));
        }
        parse_addresses("INDEX_CONTRACTS", config.index_contracts.as_deref())?;
        parse_addresses("INDEX_LOG_CONTRACTS", config.index_log_contracts.as_deref())?;
        config.validate_program()?;
        config.avail_range_alert_percents()?;
        crate::server::fee_ticket::FeeSettings::from_config(&config)
            .map_err(|error| invalid(format!("{error:#}")))?;
        Self::validate_data_availability(
            config.chain_id,
            &config.data_availability_mode(),
            config.allow_sepolia_mock_data_availability,
            config.avail_proof_lead(),
            config.data_availability_max_pending_bytes,
        )?;
        Self::validate_external_outputs(
            &config.data_availability_mode(),
            config.external_outputs_max_bytes,
        )?;
        Self::validate_external_output_upload(
            &config.data_availability_mode(),
            config.external_output_upload_url.as_deref(),
        )?;
        Self::validate_relay(
            config.chain_id,
            config.mainnet_relay,
            config.relay_max_inputs_per_round,
            config.relay_min_balance()?,
        )?;
        Ok(config)
    }

    /// Refuse an `HTTP_RPC_URL` that serves a chain other than `CHAIN_ID`.
    ///
    /// The chain rules of this server (the mainnet relay flag, the secure parameter set, the
    /// mock data availability) read `CHAIN_ID`, while every transaction goes to the
    /// chain of the RPC. For example, `CHAIN_ID=11155111` with a mainnet RPC would relay on
    /// mainnet without `MAINNET_RELAY`.
    pub async fn validate_rpc_chain(&self) -> anyhow::Result<()> {
        let provider = rpc::http_provider(&self.http_rpc_url).map_err(anyhow::Error::msg)?;
        let rpc_chain_id = provider.get_chain_id().await?;
        anyhow::ensure!(
            rpc_chain_id == self.chain_id,
            "CHAIN_ID ({}) does not match the chain of HTTP_RPC_URL ({rpc_chain_id})",
            self.chain_id
        );
        Ok(())
    }

    /// The relay balance floor in wei, from `RELAY_MIN_BALANCE_ETH`.
    pub fn relay_min_balance(&self) -> Result<Option<U256>, ConfigError> {
        Self::parse_relay_min_balance(self.relay_min_balance_eth.as_deref())
    }

    /// Parse a non-negative ETH amount into wei. `parse_ether` alone is not enough: it returns the
    /// absolute value of a negative amount.
    fn parse_relay_min_balance(value: Option<&str>) -> Result<Option<U256>, ConfigError> {
        let Some(value) = value else {
            return Ok(None);
        };
        match ParseUnits::parse_units(value.trim(), Unit::ETHER) {
            Ok(ParseUnits::U256(wei)) => Ok(Some(wei)),
            _ => Err(invalid(format!(
                "RELAY_MIN_BALANCE_ETH must be a non-negative ETH amount, got '{value}'"
            ))),
        }
    }

    /// Refuse a relay without an explicit balance floor outside local chains, and a mainnet relay
    /// that has no round limit or no floor above zero.
    ///
    /// The relay key also pays for `finalizeInput`, so the operator chooses its floor; zero relays
    /// without one. Mainnet relay spends real funds, and the slot limit alone does not bound the
    /// spend of one round.
    fn validate_relay(
        chain_id: u64,
        mainnet_relay: bool,
        max_inputs_per_round: Option<u32>,
        min_balance: Option<U256>,
    ) -> Result<(), ConfigError> {
        if min_balance.is_none() && chain_id != 1 && !is_local_chain_id(chain_id) {
            return Err(invalid(
                "RELAY_MIN_BALANCE_ETH is required outside local chains; set 0 to relay without a floor",
            ));
        }
        if chain_id != 1 || !mainnet_relay {
            return Ok(());
        }
        if max_inputs_per_round.is_none() {
            return Err(invalid(
                "MAINNET_RELAY=true requires RELAY_MAX_INPUTS_PER_ROUND",
            ));
        }
        if min_balance.is_none_or(|floor| floor.is_zero()) {
            return Err(invalid(
                "MAINNET_RELAY=true requires RELAY_MIN_BALANCE_ETH greater than zero",
            ));
        }
        Ok(())
    }

    fn validate_data_availability(
        chain_id: u64,
        mode: &str,
        allow_sepolia_mock: bool,
        proof_lead: u64,
        max_pending_bytes: u64,
    ) -> Result<(), ConfigError> {
        match mode {
            "mock" if is_local_chain_id(chain_id) => return Ok(()),
            "mock" if chain_id == SEPOLIA_CHAIN_ID && allow_sepolia_mock => return Ok(()),
            "mock" => {
                return Err(invalid(
                    "DATA_AVAILABILITY_MODE=mock is allowed only on local development chains, or on Sepolia with ALLOW_SEPOLIA_MOCK_DATA_AVAILABILITY=true",
                ))
            }
            "avail" => {}
            _ => {
                return Err(invalid(format!(
                    "unsupported DATA_AVAILABILITY_MODE '{mode}'"
                )))
            }
        }
        if proof_lead == 0 {
            return Err(invalid(
                "AVAIL_PROOF_LEAD_SECONDS must be greater than zero",
            ));
        }
        if max_pending_bytes < e3_data_availability::MAX_OBJECT_BYTES as u64 {
            return Err(invalid(format!(
                "DATA_AVAILABILITY_MAX_PENDING_BYTES must be at least {}",
                e3_data_availability::MAX_OBJECT_BYTES
            )));
        }
        Ok(())
    }

    /// Refuse an external-output allowance outside mock data availability, where ciphernodes read
    /// Avail and never this server, and one too small for a single object.
    fn validate_external_outputs(mode: &str, max_bytes: u64) -> Result<(), ConfigError> {
        if max_bytes == 0 {
            return Ok(());
        }
        if mode != "mock" {
            return Err(invalid(
                "EXTERNAL_OUTPUTS_MAX_BYTES requires DATA_AVAILABILITY_MODE=mock",
            ));
        }
        if max_bytes < e3_data_availability::MAX_OBJECT_BYTES as u64 {
            return Err(invalid(format!(
                "EXTERNAL_OUTPUTS_MAX_BYTES must be 0 or at least {}",
                e3_data_availability::MAX_OBJECT_BYTES
            )));
        }
        Ok(())
    }

    /// Refuse an upload URL outside mock data availability, where ciphernodes read Avail and
    /// never the other server, and one that cannot be the base of `{url}/objects/{hash}`. The
    /// messages never repeat the URL, which can name a private host.
    fn validate_external_output_upload(mode: &str, url: Option<&str>) -> Result<(), ConfigError> {
        let Some(url) = url else {
            return Ok(());
        };
        if mode != "mock" {
            return Err(invalid(
                "EXTERNAL_OUTPUT_UPLOAD_URL requires DATA_AVAILABILITY_MODE=mock",
            ));
        }
        let url: reqwest::Url = url
            .parse()
            .map_err(|_| invalid("EXTERNAL_OUTPUT_UPLOAD_URL is not a valid URL"))?;
        if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
            return Err(invalid(
                "EXTERNAL_OUTPUT_UPLOAD_URL must be an http(s) URL with a host",
            ));
        }
        if !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(invalid(
                "EXTERNAL_OUTPUT_UPLOAD_URL must be the availability route itself, without credentials, query or fragment",
            ));
        }
        Ok(())
    }

    /// The profile that new rounds request: the enabled one whose threshold tuple Interfold
    /// registers at `E3_PARAM_SET`. The release decides which profiles are enabled.
    pub fn e3_profile(&self) -> BfvProfile {
        profile_for_param_set(self.e3_param_set).expect("E3_PARAM_SET is validated at load")
    }

    fn validate_e3_param_set(chain_id: u64, param_set: u8) -> Result<(), ConfigError> {
        let set = |preset: BfvPreset| preset.on_chain_param_set().unwrap_or_default();
        let (insecure, secure) = (
            set(BfvPreset::InsecureThreshold64),
            set(BfvPreset::SecureThreshold8192),
        );
        let Some(profile) = profile_for_param_set(param_set) else {
            return Err(invalid(format!(
                "E3_PARAM_SET must be {insecure} (insecure-64) or {secure} (secure-8192), got {param_set}"
            )));
        };
        if chain_id == 1 && profile.threshold_preset() != BfvPreset::SecureThreshold8192 {
            return Err(invalid(format!(
                "Ethereum mainnet requires E3_PARAM_SET={secure} (secure-8192)"
            )));
        }
        Ok(())
    }
}

fn profile_for_param_set(param_set: u8) -> Option<BfvProfile> {
    BfvProfile::ALL
        .into_iter()
        .find(|profile| profile.admission_enabled() && profile.param_set() == param_set)
}

const SEPOLIA_CHAIN_ID: u64 = 11_155_111;

const fn is_local_chain_id(chain_id: u64) -> bool {
    matches!(chain_id, 1_337 | 31_337)
}

/// `warning,critical,page`: three ascending percentages between 1 and 100.
fn parse_range_alert_percents(text: &str) -> Result<[u64; 3], ConfigError> {
    let percents: Vec<u64> = text
        .split(',')
        .map(|part| part.trim().parse())
        .collect::<Result<_, _>>()
        .map_err(|_| {
            invalid("AVAIL_RANGE_ALERT_PERCENT must be three percentages, like 50,80,100")
        })?;
    match percents[..] {
        [warning, critical, page]
            if 0 < warning && warning < critical && critical < page && page <= 100 =>
        {
            Ok([warning, critical, page])
        }
        _ => Err(invalid(
            "AVAIL_RANGE_ALERT_PERCENT must be three ascending percentages between 1 and 100",
        )),
    }
}

fn invalid(message: impl Into<String>) -> ConfigError {
    ConfigError::Message(message.into())
}

/// A comma-separated address list. Blank entries are ignored.
fn parse_addresses(name: &str, list: Option<&str>) -> Result<Vec<Address>, ConfigError> {
    list.unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            entry
                .parse()
                .map_err(|_| invalid(format!("{name} entry '{entry}' is not an address")))
        })
        .collect()
}

const fn default_da_pending_bytes() -> u64 {
    1024 * 1024 * 1024
}

const fn default_voting_start_buffer_seconds() -> u64 {
    120
}

const fn default_relay_max_inputs_per_slot() -> u32 {
    3
}

const fn default_aztec_attestation_ttl_seconds() -> u64 {
    900
}

const fn default_staging_max_requests_per_slot() -> u32 {
    16
}

const fn default_staging_round_share_percent() -> u8 {
    10
}

pub(crate) const fn default_staging_root_grace_seconds() -> u64 {
    180
}

pub(crate) const fn default_staging_unproven_root_ttl_seconds() -> u64 {
    300
}

pub(crate) const fn default_staging_release_margin_seconds() -> u64 {
    3_600
}

const fn default_true() -> bool {
    true
}

fn default_ipfs_gateway() -> String {
    "https://gateway.pinata.cloud/ipfs/".to_owned()
}

pub(crate) const fn default_program_server_timeout_seconds() -> u64 {
    600
}

/// The default of `program-runner openvm`'s `OPENVM_MAX_REQUEST_BYTES`.
pub(crate) const fn default_program_server_max_request_bytes() -> u64 {
    128 * 1024 * 1024
}

/// Longer than the prover's own proof timeout (`OPENVM_PROVE_TIMEOUT_SECS`, 24 h by default), so a
/// proof that is still within its budget is never submitted a second time.
pub(crate) const fn default_compute_retry_seconds() -> u64 {
    30 * 3_600
}

pub(crate) const fn default_staging_verify_per_minute() -> u32 {
    3_000
}

pub(crate) const fn default_staging_verify_per_round_per_minute() -> u32 {
    1_200
}

const fn default_fee_ticket_ttl_seconds() -> u64 {
    1_500
}

const fn default_fee_reserved_share_percent() -> u8 {
    30
}

const fn default_fee_reissues_per_pass() -> u32 {
    2
}

const fn default_fee_reissues_per_identifier() -> u32 {
    1
}

const fn default_fee_index_slack() -> u32 {
    32
}

const fn default_fee_census_count_slot() -> u64 {
    22
}

const fn default_fee_input_count_slot() -> u64 {
    26
}

const fn default_fee_verify_slots() -> usize {
    4
}

/// `MAX_VALIDITY_PERIOD` of `CrispAztec`: a deployment that accepts shorter proofs sets its own.
const fn default_fee_zkpassport_validity_seconds() -> u64 {
    7 * 86_400
}

fn default_bb_binary_path() -> String {
    "bb".to_owned()
}

/// Loaded on first use; a missing or invalid setting stops the process with its message.
pub static CONFIG: LazyLock<Config> =
    LazyLock::new(|| Config::from_env().expect("Failed to load configuration"));

#[cfg(test)]
mod tests {
    use super::{parse_range_alert_percents, profile_for_param_set, BfvPreset, BfvProfile, Config};
    use config::{Config as ConfigManager, Environment};
    use std::collections::HashMap;

    #[derive(serde::Deserialize)]
    struct OptionalAvailConfig {
        avail_app_id: Option<u32>,
    }

    #[test]
    fn the_range_alert_percentages_are_three_ascending_values() {
        assert_eq!(
            parse_range_alert_percents("50,80,100").unwrap(),
            [50, 80, 100]
        );
        assert_eq!(
            parse_range_alert_percents(" 10 , 20,30").unwrap(),
            [10, 20, 30]
        );
        for bad in [
            "",
            "50",
            "50,80",
            "80,50,100",
            "50,80,101",
            "0,80,100",
            "50,50,100",
            "a,b,c",
            "50,80,100,100",
        ] {
            assert!(parse_range_alert_percents(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn param_sets_are_limited_and_mainnet_requires_the_secure_one() {
        let insecure = BfvPreset::InsecureThreshold64.on_chain_param_set().unwrap();
        let secure = BfvPreset::SecureThreshold8192.on_chain_param_set().unwrap();
        assert!(Config::validate_e3_param_set(11_155_111, insecure).is_ok());
        assert!(Config::validate_e3_param_set(11_155_111, secure).is_ok());
        assert!(Config::validate_e3_param_set(1, secure).is_ok());
        assert!(Config::validate_e3_param_set(1, insecure).is_err());
        // Indices 0 to 2 hold the tuples of earlier releases.
        for historical in 0..=2 {
            assert!(Config::validate_e3_param_set(31_337, historical).is_err());
        }
        assert_eq!(
            profile_for_param_set(secure),
            Some(BfvProfile::SsSecure8192)
        );
        assert_eq!(
            profile_for_param_set(insecure),
            Some(BfvProfile::SsInsecure64)
        );
    }

    #[test]
    fn avail_requires_a_nonzero_proof_lead() {
        assert!(Config::validate_data_availability(31_337, "mock", false, 0, 0).is_ok());
        assert!(Config::validate_data_availability(1, "avail", false, 10_800, 1024 * 1024).is_ok());
        assert!(Config::validate_data_availability(1, "avail", false, 0, 1024 * 1024).is_err());
        assert!(Config::validate_data_availability(1, "avail", false, 10_800, 1024).is_err());
    }

    #[test]
    fn mock_data_availability_is_local_or_acknowledged_sepolia_only() {
        assert!(Config::validate_data_availability(1, "mock", false, 0, 0).is_err());
        assert!(Config::validate_data_availability(1, "mock", true, 0, 0).is_err());
        assert!(Config::validate_data_availability(11_155_111, "mock", false, 0, 0).is_err());
        assert!(Config::validate_data_availability(11_155_111, "mock", true, 0, 0).is_ok());
        assert!(Config::validate_data_availability(1_337, "mock", false, 0, 0).is_ok());
        assert!(Config::validate_data_availability(31_337, "mock", false, 0, 0).is_ok());
    }

    #[test]
    fn external_outputs_need_mock_data_availability_and_room_for_one_object() {
        let object = e3_data_availability::MAX_OBJECT_BYTES as u64;
        assert!(Config::validate_external_outputs("avail", 0).is_ok());
        assert!(Config::validate_external_outputs("avail", object).is_err());
        assert!(Config::validate_external_outputs("mock", object - 1).is_err());
        assert!(Config::validate_external_outputs("mock", object).is_ok());
    }

    #[test]
    fn an_output_upload_url_needs_mock_data_availability_and_an_http_route() {
        let route = Some("https://private-crisp.theinterfold.com/availability");
        assert!(Config::validate_external_output_upload("avail", None).is_ok());
        assert!(Config::validate_external_output_upload("mock", None).is_ok());
        assert!(Config::validate_external_output_upload("mock", route).is_ok());
        assert!(Config::validate_external_output_upload(
            "mock",
            Some("http://127.0.0.1:4000/availability/")
        )
        .is_ok());
        assert!(Config::validate_external_output_upload("avail", route).is_err());
        for refused in [
            "private-crisp.theinterfold.com/availability",
            "ftp://private-crisp.theinterfold.com/availability",
            "https://user:secret@private-crisp.theinterfold.com/availability",
            "https://private-crisp.theinterfold.com/availability?key=1",
            "https://private-crisp.theinterfold.com/availability#top",
        ] {
            let error = Config::validate_external_output_upload("mock", Some(refused))
                .expect_err(refused)
                .to_string();
            assert!(!error.contains("secret"), "{error}");
        }
    }

    #[test]
    fn relay_needs_a_round_limit_on_mainnet_and_a_chosen_floor_off_local_chains() {
        let floor = Some(alloy::primitives::U256::from(1));
        assert!(Config::validate_relay(1, true, None, floor).is_err());
        assert!(Config::validate_relay(1, true, Some(500), None).is_err());
        // A zero floor never stops the relay, so it is not a floor.
        assert!(
            Config::validate_relay(1, true, Some(500), Some(alloy::primitives::U256::ZERO))
                .is_err()
        );
        assert!(Config::validate_relay(1, true, Some(500), floor).is_ok());
        // Without the flag, mainnet does not relay, so it needs no round limit and no floor.
        assert!(Config::validate_relay(1, false, None, None).is_ok());
        // Other chains relay without the flag and can leave the round unlimited, but the operator
        // must choose the floor: zero relays without one. Local chains need no floor.
        assert!(Config::validate_relay(11_155_111, false, None, None).is_err());
        let no_floor = Some(alloy::primitives::U256::ZERO);
        assert!(Config::validate_relay(11_155_111, false, None, no_floor).is_ok());
        assert!(Config::validate_relay(31_337, false, None, None).is_ok());
    }

    #[test]
    fn relay_balance_floor_is_a_non_negative_eth_amount() {
        assert_eq!(Config::parse_relay_min_balance(None).unwrap(), None);
        assert_eq!(
            Config::parse_relay_min_balance(Some("0.5")).unwrap(),
            Some(alloy::primitives::U256::from(500_000_000_000_000_000_u128))
        );
        // `parse_ether` alone would read this as a floor of 1 ETH.
        assert!(Config::parse_relay_min_balance(Some("-1")).is_err());
        assert!(Config::parse_relay_min_balance(Some("half")).is_err());
    }

    #[test]
    fn blank_optional_environment_value_is_unset() {
        let source = Environment::default()
            .ignore_empty(true)
            .source(Some(HashMap::from([(
                "AVAIL_APP_ID".to_owned(),
                String::new(),
            )])));
        let config: OptionalAvailConfig = ConfigManager::builder()
            .add_source(source)
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();
        assert_eq!(config.avail_app_id, None);
    }

    /// Localhost and deployments without Etherscan discovery or the round scheduler set only the
    /// required keys; every other key must stay optional.
    #[test]
    fn only_the_required_keys_must_be_set() {
        let config: Config = serde_json::from_value(serde_json::json!({
            "program_server_url": "http://127.0.0.1:3000",
            "interfold_server_url": "http://127.0.0.1:4000",
            "private_key": "test-key",
            "http_rpc_url": "http://127.0.0.1:8545",
            "ws_rpc_url": "ws://127.0.0.1:8545",
            "interfold_address": "0x1",
            "e3_program_address": "0x2",
            "ciphernode_registry_address": "0x3",
            "fee_token_address": "0x4",
            "chain_id": 31_337,
            "e3_param_set": 0,
            "e3_committee_size": 0,
            "e3_duration": 3_600,
            "e3_compute_provider_name": "test",
            "e3_compute_provider_parallel": false,
            "e3_compute_provider_batch_size": 1
        }))
        .unwrap();

        assert!(config.etherscan_api_key.is_empty());
        assert_eq!(config.cron_api_key, None);
        assert_eq!(config.voting_start_buffer_seconds, 120);
        assert_eq!(config.relay_max_inputs_per_slot, 3);
    }

    #[test]
    fn avail_signers_keep_the_single_seed_first_and_skip_repeats() {
        let seeds = |value: serde_json::Value| config_with(value).avail_signer_seeds();
        assert_eq!(seeds(serde_json::json!({})), Vec::<String>::new());
        assert_eq!(seeds(serde_json::json!({"avail_seed": "//A"})), ["//A"]);
        assert_eq!(
            seeds(serde_json::json!({"avail_seed": "//A", "avail_seeds": " //B, //A,,//C "})),
            ["//A", "//B", "//C"]
        );
    }

    fn config_with(program: serde_json::Value) -> Config {
        let mut base = serde_json::json!({
            "program_server_url": "http://127.0.0.1:3000",
            "interfold_server_url": "http://127.0.0.1:4000",
            "private_key": "test-key",
            "http_rpc_url": "http://127.0.0.1:8545",
            "ws_rpc_url": "ws://127.0.0.1:8545",
            "interfold_address": "0x1",
            "e3_program_address": "0x2",
            "ciphernode_registry_address": "0x3",
            "fee_token_address": "0x4",
            "chain_id": 31_337,
            "e3_param_set": 0,
            "e3_committee_size": 0,
            "e3_duration": 3_600,
            "e3_compute_provider_name": "test",
            "e3_compute_provider_parallel": false,
            "e3_compute_provider_batch_size": 1
        });
        base.as_object_mut()
            .unwrap()
            .extend(program.as_object().unwrap().clone());
        serde_json::from_value(base).unwrap()
    }

    #[test]
    fn an_instance_serves_the_l1_program_unless_told_otherwise() {
        let config = config_with(serde_json::json!({}));

        assert!(!config.is_aztec());
        assert!(config.validate_program().is_ok());
        assert_eq!(config.aztec_attestation_ttl_seconds, 900);
    }

    #[test]
    fn an_aztec_instance_needs_its_node_and_a_32_byte_contract() {
        let contract = format!("0x{}", "ab".repeat(32));
        let aztec = |extra: serde_json::Value| {
            let mut program = serde_json::json!({ "program_kind": "aztec" });
            program
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            config_with(program)
        };

        assert!(aztec(serde_json::json!({})).validate_program().is_err());
        assert!(
            aztec(serde_json::json!({ "aztec_node_url": "http://127.0.0.1:8080" }))
                .validate_program()
                .is_err()
        );
        // The key of the staging pass circuit is required, and the limit must allow one pass.
        let staged = |extra: serde_json::Value| {
            let mut program = serde_json::json!({
                "aztec_node_url": "http://127.0.0.1:8080",
                "aztec_contract_address": contract,
            });
            program
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            aztec(program)
        };
        assert!(staged(serde_json::json!({})).validate_program().is_err());
        assert!(staged(serde_json::json!({ "staging_pass_vk_path": " " }))
            .validate_program()
            .is_err());
        assert!(staged(serde_json::json!({
            "staging_pass_vk_path": "staging_pass.vk",
            "staging_max_requests_per_slot": 0
        }))
        .validate_program()
        .is_err());
        assert!(aztec(serde_json::json!({
            "aztec_node_url": "http://127.0.0.1:8080",
            "aztec_contract_address": "0x1234"
        }))
        .validate_program()
        .is_err());
        assert!(aztec(serde_json::json!({
            "aztec_node_url": "http://127.0.0.1:8080",
            "aztec_contract_address": contract,
            "staging_pass_vk_path": "staging_pass.vk",
            "aztec_attestation_ttl_seconds": 0
        }))
        .validate_program()
        .is_err());
        let valid = aztec(serde_json::json!({
            "aztec_node_url": "http://127.0.0.1:8080",
            "aztec_contract_address": contract,
            "staging_pass_vk_path": "staging_pass.vk"
        }));
        assert!(valid.validate_program().is_ok());
        assert!(valid.is_aztec());
        assert_eq!(valid.staging_max_requests_per_slot, 16);
        assert_eq!(valid.bb_binary_path, "bb");
    }

    #[test]
    fn staging_abuse_limits_have_defaults_and_refuse_values_that_disable_them() {
        let contract = format!("0x{}", "ab".repeat(32));
        let aztec = |extra: serde_json::Value| {
            let mut program = serde_json::json!({
                "program_kind": "aztec",
                "aztec_node_url": "http://127.0.0.1:8080",
                "aztec_contract_address": contract,
                "staging_pass_vk_path": "staging_pass.vk",
            });
            program
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            config_with(program)
        };

        let defaults = aztec(serde_json::json!({}));
        assert!(defaults.validate_program().is_ok());
        assert_eq!(defaults.staging_round_share_percent, 10);
        assert_eq!(defaults.staging_root_grace_seconds, 180);
        assert_eq!(defaults.staging_unproven_root_ttl_seconds, 300);
        assert_eq!(defaults.staging_release_margin_seconds, 3_600);
        // Expired staged bytes are kept until their round ends unless the operator asks otherwise.
        assert!(!defaults.staging_release_expired);
        assert!(
            aztec(serde_json::json!({ "staging_release_expired": true })).staging_release_expired
        );
        // Above the prover's own proof timeout (`OPENVM_PROVE_TIMEOUT_SECS`, 24 h by default): a proof
        // within its budget is never submitted a second time.
        assert!(defaults.compute_retry_seconds > 24 * 3_600);
        assert_eq!(defaults.staging_verify_per_minute, 3_000);
        assert_eq!(defaults.staging_verify_per_round_per_minute, 1_200);

        for invalid in [
            serde_json::json!({ "staging_round_share_percent": 0 }),
            serde_json::json!({ "staging_round_share_percent": 101 }),
            serde_json::json!({ "staging_unproven_root_ttl_seconds": 0 }),
            serde_json::json!({ "staging_verify_per_minute": 0 }),
            serde_json::json!({ "staging_verify_per_round_per_minute": 0 }),
        ] {
            assert!(aztec(invalid).validate_program().is_err());
        }
        // No margin is allowed: staged bytes are then released as soon as the proven chain passes them.
        assert!(
            aztec(serde_json::json!({ "staging_release_margin_seconds": 0 }))
                .validate_program()
                .is_ok()
        );
        // No grace is allowed: only the newest root then passes.
        assert!(
            aztec(serde_json::json!({ "staging_root_grace_seconds": 0 }))
                .validate_program()
                .is_ok()
        );
    }

    /// A round that accepts mock documents is staged for on a local chain, and elsewhere only when
    /// the operator says so.
    #[test]
    fn mock_rounds_are_staged_for_only_on_a_local_chain_unless_enabled() {
        let on = |chain_id: u64, setting: Option<bool>| {
            let mut program = serde_json::json!({ "chain_id": chain_id });
            if let Some(allow) = setting {
                program["staging_allow_mock_rounds"] = serde_json::json!(allow);
            }
            config_with(program).staging_allows_mock_rounds()
        };

        assert!(on(31_337, None));
        assert!(!on(1, None));
        assert!(!on(11_155_111, None));
        assert!(on(11_155_111, Some(true)));
        assert!(!on(31_337, Some(false)));
    }

    #[test]
    fn staging_gates_are_a_list_of_aztec_addresses() {
        let gates = |list: serde_json::Value| {
            config_with(serde_json::json!({ "staging_gates": list })).trusted_gates()
        };
        let (one, two) = (
            alloy::primitives::B256::repeat_byte(1),
            alloy::primitives::B256::repeat_byte(2),
        );

        assert!(gates(serde_json::Value::Null).unwrap().is_empty());
        assert!(gates("".into()).unwrap().is_empty());
        assert_eq!(gates(format!("{one}, {two}").into()).unwrap(), [one, two]);
        assert!(gates("0x8837e47c4Bb520ADE83AAB761C3B60679443af1B".into()).is_err());
    }
}
