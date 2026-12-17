// SPDX-License-Identifier: LGPL-3.0-only

//! The availability cover of a remote round.
//!
//! A program that enforces Avail availability on L1 (`availImageId() != 0`) accepts a compute proof
//! only with a second proof appended: guest B, which proves that every one of the round's `n`
//! leaves has its ciphertext hash under a VectorX data-root commitment. This module builds B's input
//! from the durable posts and bridge proofs, predicts B's journal with `avail-cover` (the code the
//! guest runs), has it proved, and holds the result until the compute guest's output arrives; it
//! appends `A || B` when it publishes. Guest B needs far more memory than a server host usually has,
//! so by default nobody proves it here: the input is served (`GET /availability/cover-input`) and a
//! seal from whoever proved it is accepted (`POST /availability/cover-seal`) once the program's
//! receipt verifier accepts it for the journal of the round as it stands. A worker of this host
//! (`COVER_PROVER_BIN`) can prove it instead.
//!
//! The state machine of a round (`CoverState`), every step durable:
//!
//! * **Tracking**: the L1 root and count are known. Waits until every leaf has its bridge proof
//!   (`availability_inputs`).
//! * **AwaitingSeal**: every leaf has its proof, the input can be built, and no worker of this host
//!   proves it: the round waits for a seal (and is checked again now and then, and halts if it can
//!   no longer be covered).
//! * **Proving**: the native cover agrees with the L1 root; the worker is running (or is retried
//!   after a failure or a restart, from the same inputs).
//! * **Ready**: the seal and ranges of B, checksummed. Verified by the receipt verifier before it
//!   is stored, and never replaced.
//! * **Halted**: a cover that must not be proved now: more ranges than L1 accepts, or inputs that
//!   disagree with the L1 root. Retried after a while, since consolidation or a fixed index can
//!   resolve it.
//!
//! The compute guest's output (`accept_output`) is held durably until the cover is ready, so that
//! its callback never has to be repeated.

use super::remote_posting::{
    avail_proof_of, AvailabilityInputs, CoverLeaf, RangeCounts, MAX_COVER_RANGES,
};
use super::*;
use crate::server::alerts;
use async_trait::async_trait;
use avail_cover::{abi_encode_tail, cover, journal, AvailProof, Header, Host, Leaf, JOURNAL_LEN};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, path::PathBuf};
use tokio::time::Instant;
use tracing::error;

const COVER_SCHEMA_VERSION: u32 = 1;
const PENDING_SCHEMA_VERSION: u32 = 1;
/// A cover that was halted is looked at again after this long.
const HALT_RETRY_SECONDS: u64 = 600;
/// A failed proof is retried after `PROVE_RETRY_BASE_SECONDS * 2^(attempts - 1)`, at most
/// `PROVE_RETRY_MAX_SECONDS`; every failure raises an alert.
const PROVE_RETRY_BASE_SECONDS: u64 = 60;
const PROVE_RETRY_MAX_SECONDS: u64 = 3_600;
/// Seals that are checked at once: each costs a rebuild of the input (if it is not cached) and a
/// call to the node.
const MAX_CONCURRENT_SEALS: usize = 2;
/// The node is asked again this often about a seal the local worker proved, and this many times.
const SEAL_CHECK_RETRY: Duration = if cfg!(test) {
    Duration::from_millis(10)
} else {
    Duration::from_secs(15)
};
const SEAL_CHECK_ATTEMPTS: u32 = 240;
/// A round that waits for a seal is checked for being coverable this often.
const SEAL_RECHECK: Duration = Duration::from_secs(600);
/// A built input is reused this long. A seal for the input a party fetched is checked against the
/// same journal. The posts can still change within it (a re-post that gets its bridge proof moves
/// the ranges), which is why a round waits for a seal only once no re-post is unproven; a seal
/// proved over an input that changed is refused, not accepted.
const PREPARED_TTL: Duration = Duration::from_secs(120);
/// The largest seal accepted (a real one is about 2 KB).
pub const MAX_SEAL_BYTES: usize = 16 * 1024;
/// A job that failed to start (an unreachable chain, say) is not started again for this long.
const JOB_RETRY: Duration = Duration::from_secs(60);
/// Staging a held output that failed (a node that is down, say) is tried again after this long.
const STAGE_RETRY: Duration = Duration::from_secs(60);
/// The range counts of a round are recomputed no more often than this: they read every post.
const RANGE_CHECK_INTERVAL: Duration = Duration::from_secs(300);
/// A state that lasts is logged again after this long.
const LOG_REPEAT: Duration = Duration::from_secs(3_600);
/// A failure to stage a held output is logged again after this long.
const STAGE_LOG_REPEAT: Duration = Duration::from_secs(600);
/// The alert that the round is lost unless its output is staged now repeats this often.
const LATE_ALERT_REPEAT: Duration = Duration::from_secs(600);
/// An alert of the same level for the same round repeats no more often than this.
const ALERT_REPEAT: Duration = Duration::from_secs(3_600);
/// How long one proof of guest B may take when `COVER_PROVE_TIMEOUT_SECS` is unset.
pub(super) const DEFAULT_PROVE_TIMEOUT_SECS: u64 = 6 * 3_600;
/// Ranges beyond the ones to eliminate that a consolidation re-posts for, because the re-posts open
/// ranges of their own.
const CONSOLIDATION_MARGIN: usize = 2;
/// An output that is not staged this long before the compute deadline gets a warning.
const STAGING_WARNING_SECONDS: u64 = 48 * 3_600;

sol! {
    struct CoverRound {
        bytes32 paramsHash;
        uint256 numOptions;
        uint256 inputLimit;
        bool keyRelayed;
        bool rootSubmitted;
        uint256 inputRoot;
        uint256 numInputs;
    }

    #[sol(rpc)]
    interface ICoverProgram {
        function availImageId() external view returns (bytes32);
        function availReceiptVerifier() external view returns (address);
        function vectorx() external view returns (address);
        function getRound(uint256 e3Id) external view returns (CoverRound memory);
    }

    #[sol(rpc)]
    interface IAvailReceiptVerifier {
        function appExeCommit() external view returns (bytes32);
        function verify(bytes seal, bytes32 imageId, bytes32 journalDigest) external view;
    }

    #[sol(rpc)]
    interface IVectorxCommitments {
        function dataRootCommitments(bytes32 rangeHash) external view returns (bytes32);
    }
}

// -- what the pipeline needs from outside -------------------------------------------------------

/// The OpenVM worker of guest B.
#[async_trait]
pub(super) trait CoverProver: Send + Sync {
    /// Prove `input` (the guest's items as the worker reads them) and return the seal. The worker
    /// checks the proof against `journal` before it answers.
    async fn prove(&self, input: Vec<u8>, journal: [u8; JOURNAL_LEN]) -> anyhow::Result<Vec<u8>>;
}

/// What the receipt verifier says of a seal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum SealCheck {
    Accepted,
    /// The verifier reverted: the seal is not a proof of guest B for the journal.
    Refused(String),
}

/// What a compute proof alone gets from the program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ProofCheck {
    /// The compute proof is valid and the program asks for a cover next.
    CoverRequired,
    /// The program accepted the proof as it is: nothing to cover.
    Accepted,
}

/// The chain reads of the pipeline.
#[async_trait]
pub(super) trait CoverChain: Send + Sync {
    /// `vectorx.dataRootCommitments(rangeHash)`.
    async fn range_commitment(&self, range_hash: [u8; 32]) -> anyhow::Result<[u8; 32]>;
    /// `Round.inputRoot` and `Round.numInputs` of the program.
    async fn round(&self, e3_id: U256) -> anyhow::Result<([u8; 32], u64)>;
    /// Execute the program's proof check on a compute proof that has no cover yet.
    async fn check_compute_proof(
        &self,
        e3_id: U256,
        ciphertext_hash: B256,
        commitment: B256,
        proof: Vec<u8>,
    ) -> anyhow::Result<ProofCheck>;
    /// The program's availability receipt verifier on a seal: `verify(seal, availImageId,
    /// journalDigest)`. A seal it refuses is an answer; a node that could not be asked is an error.
    async fn verify_seal(&self, seal: &[u8], journal_digest: [u8; 32])
        -> anyhow::Result<SealCheck>;
    /// The checks Interfold will run at publication, on the complete proof.
    async fn validate_output(
        &self,
        e3_id: U256,
        ciphertext_hash: B256,
        commitment: B256,
        proof: Vec<u8>,
    ) -> anyhow::Result<()>;
}

// -- durable records ----------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct CoverRecord {
    schema_version: u32,
    /// `Round.inputRoot` and `Round.numInputs` the cover is for. A different pair replaces the
    /// record.
    root: [u8; 32],
    n: u64,
    state: CoverState,
    updated_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum CoverState {
    /// `n == 0`: L1 asks for no cover.
    NotRequired,
    Tracking,
    /// Every leaf has its proof and no worker of this host proves it: the cover waits for a seal
    /// from whoever proves the input (`GET /availability/cover-input`, `POST /availability/cover-seal`).
    AwaitingSeal,
    Halted {
        reason: String,
        /// Seconds. The round is looked at again from then on.
        until: u64,
    },
    Proving {
        attempts: u32,
        /// Seconds of the end of the last failed attempt, zero before one.
        last_failure: u64,
        last_error: Option<String>,
    },
    Ready(ReadyCover),
}

/// What guest B produced for a round.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ReadyCover {
    seal: Vec<u8>,
    /// `(rangeHash, commitment)`, ascending by commitment: what the program decodes.
    ranges: Vec<([u8; 32], [u8; 32])>,
    /// `sha256` of the journal B proved, for the operator.
    journal_sha256: [u8; 32],
    /// `sha256(abi_encode_tail(seal, ranges))`: a record that fails it is not used.
    checksum: [u8; 32],
}

impl ReadyCover {
    fn new(seal: Vec<u8>, ranges: Vec<([u8; 32], [u8; 32])>, journal_sha256: [u8; 32]) -> Self {
        let checksum = Sha256::digest(abi_encode_tail(&seal, &ranges)).into();
        Self {
            seal,
            ranges,
            journal_sha256,
            checksum,
        }
    }

    fn is_intact(&self) -> bool {
        let tail: [u8; 32] = Sha256::digest(abi_encode_tail(&self.seal, &self.ranges)).into();
        !self.seal.is_empty() && !self.ranges.is_empty() && tail == self.checksum
    }
}

/// The compute guest's output of a round, held until the cover is ready.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct PendingOutput {
    schema_version: u32,
    ciphertext: Vec<u8>,
    commitment: [u8; 32],
    /// The compute proof as the program server returned it: `abi.encode(seal, paramsHash, root)`.
    proof_a: Vec<u8>,
    received_at: u64,
    /// `stage_output` accepted the complete proof.
    staged: bool,
    /// The program accepted `proof_a` as it is: no cover is appended.
    #[serde(default)]
    accepted_alone: bool,
}

fn round_key(e3_id: U256) -> [u8; 32] {
    e3_id.to_be_bytes::<32>()
}

fn backoff_seconds(attempts: u32) -> u64 {
    PROVE_RETRY_BASE_SECONDS
        .saturating_mul(1u64 << attempts.saturating_sub(1).min(20))
        .min(PROVE_RETRY_MAX_SECONDS)
}

// -- alerts -------------------------------------------------------------------------------------

/// How close a round's range count is to what L1 accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum RangeAlert {
    Warning,
    Critical,
    Page,
}

/// The counts at which the range count alerts: percentages of the cap, from
/// `AVAIL_RANGE_ALERT_PERCENT` (default 50, 80, 100 of 1,024: 512, 819, 1,024).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RangeAlerts {
    warning: usize,
    critical: usize,
    page: usize,
}

impl RangeAlerts {
    pub(super) fn new(cap: usize, percents: [u64; 3]) -> Self {
        let at = |percent: u64| (cap as u64 * percent / 100) as usize;
        Self {
            warning: at(percents[0]),
            critical: at(percents[1]),
            page: at(percents[2]),
        }
    }

    pub(super) fn level(&self, ranges: usize) -> Option<RangeAlert> {
        if ranges >= self.page {
            Some(RangeAlert::Page)
        } else if ranges >= self.critical {
            Some(RangeAlert::Critical)
        } else if ranges >= self.warning {
            Some(RangeAlert::Warning)
        } else {
            None
        }
    }
}

/// How the time left to the compute deadline stands against the output that is not staged yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoverTiming {
    Ok,
    /// Inside 48 hours.
    Warning,
    /// The output must be staged at once: its own Avail post and VectorX proof need
    /// `AVAIL_PROOF_LEAD_SECONDS`, and the compute margin comes before that.
    Late,
}

pub(super) fn cover_timing(seconds_left: u64, proof_lead: u64, margin: u64) -> CoverTiming {
    if seconds_left <= proof_lead.saturating_add(margin) {
        CoverTiming::Late
    } else if seconds_left <= STAGING_WARNING_SECONDS {
        CoverTiming::Warning
    } else {
        CoverTiming::Ok
    }
}

// -- the pipeline -------------------------------------------------------------------------------

pub(super) struct CoverPipeline {
    records: Tree,
    pending: Tree,
    /// Puts the file of a held output (a large value) on the disk: set by `with_cover`.
    blob_sync: Option<Arc<crate::server::database::BlobSync>>,
    chain_id: u64,
    program: [u8; 20],
    /// The worker of this host, for development. Without one the cover is proved elsewhere and its
    /// seal is submitted (`submit_cover_seal`).
    prover: Option<Arc<dyn CoverProver>>,
    chain: Arc<dyn CoverChain>,
    /// The execution commitment of guest B that this release pins, served with the input so that
    /// the party that proves it can check its executable.
    exe_commit: String,
    /// One proof at a time: a GPU proof needs most of the card's memory.
    prover_slot: Arc<Semaphore>,
    /// The input of each round that was asked for, built once: it hashes every leaf.
    prepared: Mutex<HashMap<U256, (Instant, Arc<Prepared>)>>,
    /// One input is built at a time, and a few seals are checked at a time.
    build_slot: Semaphore,
    seal_slots: Semaphore,
    /// The rounds with a job running in this process.
    running: Mutex<HashSet<U256>>,
    job_failed_at: Mutex<HashMap<U256, Instant>>,
    /// When staging a held output last failed, so the pass does not repeat it every few seconds.
    stage_failed_at: Mutex<HashMap<U256, Instant>>,
    alerts: RangeAlerts,
    range_watch: Mutex<HashMap<U256, RangeWatch>>,
    /// The last message of each kind logged for a round, with the value it reported.
    logged: Mutex<LoggedMessages>,
    /// Re-post leaves to consolidate ranges past the critical level (`AVAIL_CONSOLIDATE_RANGES`).
    consolidate: bool,
    consolidating: Mutex<HashSet<U256>>,
    proof_lead_seconds: u64,
    margin_seconds: u64,
}

/// The last message of each kind logged for a round, and the value it reported.
type LoggedMessages = HashMap<(U256, &'static str), (u64, Instant)>;

struct RangeWatch {
    checked: Option<Instant>,
    alerted: Option<(RangeAlert, Instant)>,
}

/// What a caller of `accept_output` gets.
#[derive(Debug)]
pub enum OutputAcceptance {
    /// The complete proof was accepted and the output is a job.
    Staged(AvailabilityJobView),
    /// The compute proof is valid and kept; the output is staged when the cover is ready.
    Held,
}

/// The state of a round's cover and output, as `GET /availability/cover/{e3}` serves it.
#[derive(Debug, Serialize)]
pub struct CoverView {
    pub e3_id: String,
    pub input_root: String,
    pub num_inputs: u64,
    /// `not_required`, `tracking`, `awaiting_seal`, `halted`, `proving` or `ready`.
    pub cover: &'static str,
    pub detail: Option<String>,
    /// Present once the cover and the compute proof exist: the complete proof, as
    /// `publishCiphertextOutput` takes it, with what Interfold checks it against.
    pub output: Option<CoverOutputView>,
}

#[derive(Debug, Serialize)]
pub struct CoverOutputView {
    pub proof: String,
    pub ciphertext_hash: String,
    pub ciphertext_commitment: String,
    pub staged: bool,
}

/// What a pipeline is made of.
pub(super) struct CoverSettings {
    pub(super) chain_id: u64,
    pub(super) program: [u8; 20],
    pub(super) prover: Option<Arc<dyn CoverProver>>,
    pub(super) chain: Arc<dyn CoverChain>,
    pub(super) exe_commit: String,
    pub(super) alerts: RangeAlerts,
    /// Re-post leaves to consolidate ranges past the critical level (`AVAIL_CONSOLIDATE_RANGES`).
    pub(super) consolidate: bool,
    pub(super) proof_lead_seconds: u64,
    pub(super) margin_seconds: u64,
}

impl CoverPipeline {
    pub(super) fn new(db: &Db, settings: CoverSettings) -> anyhow::Result<Self> {
        Ok(Self {
            records: db.open_tree("avail-cover")?,
            pending: db.open_tree("avail-cover-pending-output")?,
            chain_id: settings.chain_id,
            program: settings.program,
            prover: settings.prover,
            chain: settings.chain,
            exe_commit: settings.exe_commit,
            blob_sync: None,
            prepared: Mutex::default(),
            build_slot: Semaphore::new(1),
            seal_slots: Semaphore::new(MAX_CONCURRENT_SEALS),
            prover_slot: Arc::new(Semaphore::new(1)),
            running: Mutex::default(),
            job_failed_at: Mutex::default(),
            stage_failed_at: Mutex::default(),
            alerts: settings.alerts,
            range_watch: Mutex::default(),
            logged: Mutex::default(),
            consolidate: settings.consolidate,
            consolidating: Mutex::default(),
            proof_lead_seconds: settings.proof_lead_seconds,
            margin_seconds: settings.margin_seconds,
        })
    }

    fn record(&self, e3_id: U256) -> anyhow::Result<Option<CoverRecord>> {
        self.records
            .get(round_key(e3_id))?
            .map(|bytes| {
                decode_versioned(
                    &bytes,
                    "availability cover",
                    COVER_SCHEMA_VERSION,
                    |record: &CoverRecord| record.schema_version,
                )
            })
            .transpose()
    }

    fn save(&self, e3_id: U256, record: &CoverRecord) -> anyhow::Result<()> {
        self.records
            .insert(round_key(e3_id), serde_json::to_vec(record)?)?;
        self.records.flush()?;
        Ok(())
    }

    fn pending_output(&self, e3_id: U256) -> anyhow::Result<Option<PendingOutput>> {
        self.pending
            .get(round_key(e3_id))?
            .map(|bytes| {
                decode_versioned(
                    &bytes,
                    "pending output",
                    PENDING_SCHEMA_VERSION,
                    |output: &PendingOutput| output.schema_version,
                )
            })
            .transpose()
    }

    /// Keep the first valid output of a round; a later one is the same statement.
    fn hold(&self, e3_id: U256, output: &PendingOutput) -> anyhow::Result<()> {
        let _ = self.pending.compare_and_swap(
            round_key(e3_id),
            None::<&[u8]>,
            Some(serde_json::to_vec(output)?),
        )?;
        self.pending.flush()?;
        self.sync_blobs()?;
        Ok(())
    }

    /// A held output is a large value: its file is on the disk before the callback is answered, or
    /// a crash would lose the compute guest's output and cost a second proof.
    fn sync_blobs(&self) -> anyhow::Result<()> {
        if let Some(blobs) = &self.blob_sync {
            blobs.sync_new().map_err(|error| {
                anyhow::anyhow!("could not sync the held output to the disk: {error}")
            })?;
        }
        Ok(())
    }

    fn mark_staged(&self, e3_id: U256) -> anyhow::Result<()> {
        if let Some(mut output) = self.pending_output(e3_id)? {
            output.staged = true;
            self.pending
                .insert(round_key(e3_id), serde_json::to_vec(&output)?)?;
            self.pending.flush()?;
            self.sync_blobs()?;
        }
        Ok(())
    }

    /// The ready cover of a round whose record is for `root` and `n`, if it is intact.
    fn ready(&self, e3_id: U256) -> anyhow::Result<Option<ReadyCover>> {
        match self.record(e3_id)? {
            Some(CoverRecord {
                state: CoverState::Ready(ready),
                ..
            }) if ready.is_intact() => Ok(Some(ready)),
            Some(CoverRecord {
                state: CoverState::Ready(_),
                ..
            }) => Ok(None),
            _ => Ok(None),
        }
    }

    fn all_records(&self) -> anyhow::Result<Vec<(U256, CoverRecord)>> {
        let mut records = Vec::new();
        for entry in self.records.iter() {
            let (key, bytes) = entry?;
            let e3_id = U256::from_be_slice(&key);
            records.push((
                e3_id,
                decode_versioned(
                    &bytes,
                    "availability cover",
                    COVER_SCHEMA_VERSION,
                    |record: &CoverRecord| record.schema_version,
                )?,
            ));
        }
        Ok(records)
    }

    /// Whether to log a message of `kind` for a round: when its `value` changed, or `every` has
    /// passed since the last one. A pass runs every 15 seconds, and a state that lasts for hours
    /// should not log on each.
    fn should_log(&self, e3_id: U256, kind: &'static str, value: u64, every: Duration) -> bool {
        let mut logged = lock(&self.logged);
        match logged.get(&(e3_id, kind)) {
            Some((last, at)) if *last == value && at.elapsed() < every => false,
            _ => {
                logged.insert((e3_id, kind), (value, Instant::now()));
                true
            }
        }
    }

    /// `vectorx.dataRootCommitments(rangeHash)`.
    pub(super) async fn chain_commitment(&self, range_hash: [u8; 32]) -> anyhow::Result<[u8; 32]> {
        self.chain.range_commitment(range_hash).await
    }

    fn cached_prepared(&self, e3_id: U256, root: [u8; 32], n: u64) -> Option<Arc<Prepared>> {
        lock(&self.prepared)
            .get(&e3_id)
            .filter(|(at, held)| at.elapsed() < PREPARED_TTL && held.root == root && held.n == n)
            .map(|(_, held)| Arc::clone(held))
    }

    fn remember_prepared(&self, e3_id: U256, prepared: &Arc<Prepared>) {
        let mut held = lock(&self.prepared);
        held.retain(|_, (at, _)| at.elapsed() < PREPARED_TTL);
        held.insert(e3_id, (Instant::now(), Arc::clone(prepared)));
    }

    fn begin(&self, e3_id: U256) -> bool {
        lock(&self.running).insert(e3_id)
    }

    fn end(&self, e3_id: U256) {
        lock(&self.running).remove(&e3_id);
    }

    fn is_running(&self, e3_id: U256) -> bool {
        lock(&self.running).contains(&e3_id)
    }

    /// Replace a round's record only while it is still for the root and count the caller worked
    /// from: a proof that finishes after the root changed must not overwrite the new record. An
    /// intact `Ready` is never replaced (`false`).
    fn update_if(
        &self,
        e3_id: U256,
        root: [u8; 32],
        n: u64,
        state: CoverState,
    ) -> anyhow::Result<bool> {
        loop {
            let Some(held) = self.records.get(round_key(e3_id))? else {
                return Ok(false);
            };
            let record: CoverRecord = decode_versioned(
                &held,
                "availability cover",
                COVER_SCHEMA_VERSION,
                |record: &CoverRecord| record.schema_version,
            )?;
            if record.root != root || record.n != n {
                return Ok(false);
            }
            // A verified cover is final for its root: a stale pass, a failing worker attempt or a
            // second seal must not replace it.
            if matches!(&record.state, CoverState::Ready(ready) if ready.is_intact()) {
                return Ok(false);
            }
            let next = serde_json::to_vec(&CoverRecord {
                schema_version: COVER_SCHEMA_VERSION,
                root,
                n,
                state: state.clone(),
                updated_at: wall_clock_seconds(),
            })?;
            if self
                .records
                .compare_and_swap(round_key(e3_id), Some(held), Some(next))?
                .is_ok()
            {
                self.records.flush()?;
                return Ok(true);
            }
        }
    }
}

// -- building the guest's input -----------------------------------------------------------------

/// Why a cover cannot be built from the inputs at hand.
#[derive(Debug)]
enum Unbuildable {
    /// More ranges than L1 accepts.
    TooManyRanges(usize),
    /// The inputs are not a cover of the L1 root.
    Inconsistent(String),
}

struct Built {
    /// The guest's items as `write_items` frames them.
    input: Vec<u8>,
    journal: [u8; JOURNAL_LEN],
    commitments: Vec<[u8; 32]>,
    /// The distinct `rangeHash` of the leaves' proofs.
    range_hashes: Vec<[u8; 32]>,
}

fn proof_of(leaf: &CoverLeaf) -> anyhow::Result<(AvailProof, [u8; 32])> {
    avail_proof_of(&leaf.abi_proof, &leaf.ct_hash)
        .map_err(|error| anyhow::anyhow!("input {}: {error:#}", leaf.index))
}

/// The cover of the round `leaves` make up, computed natively with the code the guest runs, and
/// the guest's input. Refuses anything the guest would refuse, and more than L1's range cap.
fn build_cover(
    chain_id: u64,
    program: [u8; 20],
    e3_id: U256,
    root: [u8; 32],
    n: u64,
    leaves: &[CoverLeaf],
) -> Result<Built, Unbuildable> {
    if leaves.len() as u64 != n {
        return Err(Unbuildable::Inconsistent(format!(
            "{} leaves for a round of {n}",
            leaves.len()
        )));
    }
    let mut proofs = Vec::with_capacity(leaves.len());
    let mut range_hashes = BTreeSet::new();
    for leaf in leaves {
        let (proof, range_hash) =
            proof_of(leaf).map_err(|error| Unbuildable::Inconsistent(format!("{error:#}")))?;
        range_hashes.insert(range_hash);
        proofs.push(proof);
    }
    // Before any hashing: the program refuses such a cover whatever it proves.
    if range_hashes.len() > MAX_COVER_RANGES {
        return Err(Unbuildable::TooManyRanges(range_hashes.len()));
    }
    let header = Header {
        chain_id,
        program,
        e3_id: e3_id.to_be_bytes(),
        n,
        root,
    };
    let leaves: Vec<Leaf> = leaves
        .iter()
        .zip(proofs)
        .map(|(leaf, proof)| Leaf {
            ct_hash: leaf.ct_hash,
            commitment: leaf.commitment,
            slot: leaf.slot,
            parent_plus_one: leaf.parent_plus_one,
            proof,
        })
        .collect();
    let covered = cover(Host::new(), &header, leaves.iter().cloned().map(Ok)).map_err(|error| {
        Unbuildable::Inconsistent(format!(
            "the inputs are not a cover of the L1 root: {error:?}"
        ))
    })?;
    let journal = journal::<Host>(&header, &covered);
    let mut items: Vec<Vec<u8>> = Vec::with_capacity(leaves.len() + 1);
    items.push(header.encode().to_vec());
    items.extend(leaves.iter().map(Leaf::encode));
    let mut input = Vec::new();
    e3_openvm_types::write_items(&mut input, items.iter().map(Vec::as_slice)).map_err(|error| {
        Unbuildable::Inconsistent(format!("the guest input cannot be framed: {error}"))
    })?;
    Ok(Built {
        input,
        journal,
        commitments: covered.commitments,
        range_hashes: range_hashes.into_iter().collect(),
    })
}

/// Why the ranges of a cover could not be resolved against VectorX, and which range hashes are to
/// blame.
struct RangeFailure {
    reason: String,
    offending: Vec<[u8; 32]>,
}

/// Pair each range hash with its VectorX commitment, ascending by commitment, and require that they
/// are exactly the commitments the cover used, one range hash for each.
async fn resolve_ranges(
    chain: &dyn CoverChain,
    built: &Built,
) -> anyhow::Result<Result<Vec<([u8; 32], [u8; 32])>, RangeFailure>> {
    let mut ranges = Vec::with_capacity(built.range_hashes.len());
    for range_hash in &built.range_hashes {
        ranges.push((*range_hash, chain.range_commitment(*range_hash).await?));
    }
    ranges.sort_by_key(|(_, commitment)| *commitment);
    let commitments: Vec<[u8; 32]> = ranges.iter().map(|(_, commitment)| *commitment).collect();
    if let Some(pair) = ranges.windows(2).find(|pair| pair[0].1 == pair[1].1) {
        return Ok(Err(RangeFailure {
            reason: "two range hashes have the same commitment".to_owned(),
            offending: vec![pair[0].0, pair[1].0],
        }));
    }
    if commitments != built.commitments {
        // The ranges whose commitment is not one the cover used: their proofs are the suspect.
        let offending = ranges
            .iter()
            .filter(|(_, commitment)| !built.commitments.contains(commitment))
            .map(|(range_hash, _)| *range_hash)
            .collect();
        return Ok(Err(RangeFailure {
            reason: "the commitments VectorX holds for the proofs' ranges are not the ones the cover used"
                .to_owned(),
            offending,
        }));
    }
    Ok(Ok(ranges))
}

/// `proof_a` with the cover appended, as `AvailCover.tail` reads it: the compute proof must be the
/// canonical ABI tuple `(bytes seal, bytes32, bytes32)`, which the tail follows directly.
pub(super) fn with_cover_tail(
    proof_a: &[u8],
    seal: &[u8],
    ranges: &[([u8; 32], [u8; 32])],
) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(proof_a.len() >= 0x80, "the compute proof is too short");
    let word = |at: usize| U256::from_be_slice(&proof_a[at..at + 32]);
    anyhow::ensure!(
        word(0) == U256::from(0x60u64),
        "the compute proof is not the canonical ABI tuple"
    );
    let seal_length = usize::try_from(word(0x60))
        .ok()
        .filter(|length| *length <= proof_a.len())
        .ok_or_else(|| anyhow::anyhow!("the compute proof is not the canonical ABI tuple"))?;
    anyhow::ensure!(
        proof_a.len() == 0x80 + seal_length.div_ceil(32) * 32,
        "the compute proof is not exactly the canonical ABI tuple"
    );
    let mut proof = proof_a.to_vec();
    proof.extend_from_slice(&abi_encode_tail(seal, ranges));
    Ok(proof)
}

// -- the service side ---------------------------------------------------------------------------

impl AvailabilityService {
    /// Whether this instance proves the availability cover of its rounds.
    pub fn covers_rounds(&self) -> bool {
        self.cover.is_some()
    }

    /// Record the root and count that L1 holds for a round, which the cover is for. A different
    /// pair replaces what was recorded: a cover is never kept for another root.
    pub fn note_input_root(
        &self,
        e3_id: U256,
        root: [u8; 32],
        num_inputs: u64,
    ) -> anyhow::Result<()> {
        let Some(cover) = &self.cover else {
            return Ok(());
        };
        if let Some(held) = cover.record(e3_id)? {
            if held.root == root && held.n == num_inputs {
                return Ok(());
            }
            warn!(
                "[e3_id={e3_id}] The L1 input root of the round changed; the availability cover, the \
                 held output and anything else built for the old root are discarded"
            );
            cover.pending.remove(round_key(e3_id))?;
            cover.pending.flush()?;
        }
        cover.save(
            e3_id,
            &CoverRecord {
                schema_version: COVER_SCHEMA_VERSION,
                root,
                n: num_inputs,
                state: if num_inputs == 0 {
                    CoverState::NotRequired
                } else {
                    CoverState::Tracking
                },
                updated_at: wall_clock_seconds(),
            },
        )
    }

    /// The round is over: drop what the cover kept for it.
    pub fn finish_cover_round(&self, e3_id: U256) {
        let Some(cover) = &self.cover else {
            return;
        };
        let result = cover
            .records
            .remove(round_key(e3_id))
            .and_then(|_| cover.pending.remove(round_key(e3_id)))
            .and_then(|_| cover.records.flush().and(cover.pending.flush()));
        if let Err(error) = result {
            warn!("[e3_id={e3_id}] Could not drop the availability cover of a finished round: {error}");
        }
        lock(&cover.prepared)
            .retain(|round, (at, _)| *round != e3_id && at.elapsed() < PREPARED_TTL);
        lock(&cover.range_watch).remove(&e3_id);
        lock(&cover.job_failed_at).remove(&e3_id);
        lock(&cover.stage_failed_at).remove(&e3_id);
        lock(&cover.logged).retain(|(round, _), _| *round != e3_id);
    }

    /// Whether a round still owes its output to the chain: the cover is enforced, the round has
    /// inputs and the complete output was not accepted yet.
    pub fn cover_outstanding(&self, e3_id: U256) -> bool {
        let Some(cover) = &self.cover else {
            return false;
        };
        let Ok(Some(record)) = cover.record(e3_id) else {
            return false;
        };
        if record.n == 0 {
            return false;
        }
        !cover
            .pending_output(e3_id)
            .ok()
            .flatten()
            .is_some_and(|output| output.staged)
    }

    /// Whether the compute guest's output for the round reached this server: held for its cover, or
    /// staged. A round that has not got it back may have lost the proof.
    pub fn compute_output_received(&self, e3_id: U256) -> bool {
        self.cover
            .as_ref()
            .is_some_and(|cover| cover.pending_output(e3_id).ok().flatten().is_some())
    }

    /// Judge the time left to the compute deadline against the output that is not staged yet,
    /// raising an alert on every call from the point the round is at risk.
    pub fn assess_cover_timing(&self, e3_id: U256, seconds_left: u64) -> CoverTiming {
        let Some(cover) = &self.cover else {
            return CoverTiming::Ok;
        };
        let timing = cover_timing(seconds_left, cover.proof_lead_seconds, cover.margin_seconds);
        let state = match cover.record(e3_id) {
            Ok(Some(record)) => cover_label(&record.state),
            _ => "unknown",
        };
        let (kind, every) = match timing {
            CoverTiming::Late => ("late", LATE_ALERT_REPEAT),
            CoverTiming::Warning => ("warning", LOG_REPEAT),
            CoverTiming::Ok => return timing,
        };
        if !cover.should_log(e3_id, kind, 0, every) {
            return timing;
        }
        let code = if state == "awaiting_seal" {
            "cover_waits_for_seal"
        } else {
            "cover_output_not_staged"
        };
        let text = format!(
            "{seconds_left} s remain to the compute deadline and the output is not staged (cover {state})"
        );
        match timing {
            CoverTiming::Late => alerts::raise(
                alerts::Severity::Page,
                code,
                Some(&e3_id.to_string()),
                &text,
            ),
            CoverTiming::Warning => alerts::raise(
                alerts::Severity::Warning,
                code,
                Some(&e3_id.to_string()),
                &text,
            ),
            CoverTiming::Ok => {}
        }
        match timing {
            CoverTiming::Late => error!(
                "[e3_id={e3_id}] {seconds_left} s remain to the compute deadline and the output is not \
                 staged (cover {state}{}); the output needs its own Avail post and VectorX proof, which \
                 take AVAIL_PROOF_LEAD_SECONDS ({} s). The round is lost unless it is staged now",
                if state == "awaiting_seal" {
                    ": a seal must be submitted to POST /availability/cover-seal now"
                } else {
                    ""
                },
                cover.proof_lead_seconds
            ),
            CoverTiming::Warning => warn!(
                "[e3_id={e3_id}] {seconds_left} s remain to the compute deadline and the output is not \
                 staged (cover {state})"
            ),
            CoverTiming::Ok => {}
        }
        timing
    }

    /// The compute guest's output for a round, from the program server's callback.
    ///
    /// Without a cover to wait for (the program does not enforce one, or the round has no inputs)
    /// this is `stage_output`. Otherwise the compute proof is checked by the program, and kept
    /// durably until the cover is ready; the callback is never repeated.
    pub async fn accept_output(
        &self,
        e3_id: &str,
        ciphertext: Vec<u8>,
        ciphertext_commitment: [u8; 32],
        compute_proof: Vec<u8>,
    ) -> anyhow::Result<OutputAcceptance> {
        let Some(cover) = self.cover.clone() else {
            return Ok(OutputAcceptance::Staged(
                self.stage_output(e3_id, ciphertext, ciphertext_commitment, compute_proof)
                    .await?,
            ));
        };
        let e3_id = canonical_e3_id(e3_id)?;
        let round = e3_id_to_u256(&e3_id)?;
        e3_data_availability::validate_object_bytes(&ciphertext)?;
        let hash = keccak256(&ciphertext);
        // The program must accept the compute guest's part before anything is kept for it: the
        // route is open, and a held output is storage. `CoverMissing` is reached only by a valid
        // compute proof, so it confirms one.
        let check = cover
            .chain
            .check_compute_proof(
                round,
                hash,
                B256::from(ciphertext_commitment),
                compute_proof.clone(),
            )
            .await
            .map_err(|error| {
                anyhow::anyhow!("the aggregate ciphertext proof is not acceptable: {error:#}")
            })?;
        // One durable path whatever the state of the cover: keep the output first, then stage it.
        // A failure to stage (an L1 read, storage) leaves it held, and the pass retries, so the
        // program server's callback is never what the round depends on.
        cover.hold(
            round,
            &PendingOutput {
                schema_version: PENDING_SCHEMA_VERSION,
                ciphertext,
                commitment: ciphertext_commitment,
                proof_a: compute_proof,
                received_at: wall_clock_seconds(),
                staged: false,
                accepted_alone: check == ProofCheck::Accepted,
            },
        )?;
        let held = cover
            .pending_output(round)?
            .ok_or_else(|| anyhow::anyhow!("the held output disappeared"))?;
        match self.stage_held(&cover, round, &held).await {
            Ok(Some(view)) => Ok(OutputAcceptance::Staged(view)),
            Ok(None) => {
                info!("[e3_id={e3_id}] Holding the aggregate ciphertext until the availability cover is ready");
                Ok(OutputAcceptance::Held)
            }
            Err(error) => {
                lock(&cover.stage_failed_at).insert(round, Instant::now());
                warn!("[e3_id={e3_id}] The aggregate ciphertext is held; staging it failed and is retried: {error:#}");
                Ok(OutputAcceptance::Held)
            }
        }
    }

    /// Stage a held output with the cover appended, if the cover is ready (or none is needed).
    /// Idempotent: `stage_output` answers with the job it made before.
    async fn stage_held(
        &self,
        cover: &CoverPipeline,
        e3_id: U256,
        output: &PendingOutput,
    ) -> anyhow::Result<Option<AvailabilityJobView>> {
        let alone = output.accepted_alone
            || matches!(
                cover.record(e3_id)?,
                Some(CoverRecord {
                    state: CoverState::NotRequired,
                    ..
                })
            );
        let proof = if alone {
            output.proof_a.clone()
        } else {
            match cover.ready(e3_id)? {
                Some(ready) => with_cover_tail(&output.proof_a, &ready.seal, &ready.ranges)?,
                None => return Ok(None),
            }
        };
        let view = self
            .stage_output(
                &e3_id.to_string(),
                output.ciphertext.clone(),
                output.commitment,
                proof,
            )
            .await?;
        cover.mark_staged(e3_id)?;
        Ok(Some(view))
    }

    /// Stage a held output whose cover is ready. Returns whether it was staged now.
    async fn complete_pending(&self, cover: &CoverPipeline, e3_id: U256) -> anyhow::Result<bool> {
        let Some(output) = cover.pending_output(e3_id)? else {
            return Ok(false);
        };
        if output.staged {
            return Ok(false);
        }
        let staged = self.stage_held(cover, e3_id, &output).await?.is_some();
        if staged {
            info!("[e3_id={e3_id}] Staged the aggregate ciphertext with its availability cover");
        }
        Ok(staged)
    }

    /// The cover and output of a round, or `None` when this instance serves no cover for it.
    pub fn cover_view(&self, e3_id: U256) -> anyhow::Result<Option<CoverView>> {
        let Some(cover) = &self.cover else {
            return Ok(None);
        };
        let Some(record) = cover.record(e3_id)? else {
            return Ok(None);
        };
        let detail = match &record.state {
            CoverState::Halted { reason, .. } => Some(reason.clone()),
            CoverState::Proving {
                attempts,
                last_error,
                ..
            } => Some(match last_error {
                // What failed is in the log: it can name hosts and the worker's output.
                Some(_) => format!("attempt {attempts}; the last attempt failed"),
                None => format!("attempt {attempts}"),
            }),
            _ => None,
        };
        let output = match cover.pending_output(e3_id)? {
            Some(output) => {
                let proof = match &record.state {
                    CoverState::NotRequired => Some(output.proof_a.clone()),
                    CoverState::Ready(ready) if ready.is_intact() => Some(with_cover_tail(
                        &output.proof_a,
                        &ready.seal,
                        &ready.ranges,
                    )?),
                    _ => None,
                };
                proof.map(|proof| CoverOutputView {
                    proof: alloy::hex::encode_prefixed(proof),
                    ciphertext_hash: alloy::hex::encode_prefixed(keccak256(&output.ciphertext)),
                    ciphertext_commitment: alloy::hex::encode_prefixed(output.commitment),
                    staged: output.staged,
                })
            }
            None => None,
        };
        Ok(Some(CoverView {
            e3_id: e3_id.to_string(),
            input_root: alloy::hex::encode_prefixed(record.root),
            num_inputs: record.n,
            cover: cover_label(&record.state),
            detail,
            output,
        }))
    }

    /// One pass over the rounds that have a cover: advance each, and stage the outputs that were
    /// waiting for one.
    pub async fn cover_pass(self: &Arc<Self>) {
        let Some(cover) = self.cover.clone() else {
            return;
        };
        let records = match cover.all_records() {
            Ok(records) => records,
            Err(error) => {
                error!("Could not read the availability covers: {error:#}");
                return;
            }
        };
        for (e3_id, record) in records {
            if let Err(error) = self.cover_round(&cover, e3_id, record).await {
                warn!("[e3_id={e3_id}] The availability cover pass failed: {error:#}");
            }
        }
    }

    async fn cover_round(
        self: &Arc<Self>,
        cover: &Arc<CoverPipeline>,
        e3_id: U256,
        record: CoverRecord,
    ) -> anyhow::Result<()> {
        let now = wall_clock_seconds();
        match &record.state {
            CoverState::Ready(ready) if !ready.is_intact() => {
                error!(
                    "[e3_id={e3_id}] The stored availability cover fails its checksum; it is proved again"
                );
                cover.update_if(e3_id, record.root, record.n, CoverState::Tracking)?;
            }
            CoverState::NotRequired | CoverState::Ready(_) => {
                let waiting = lock(&cover.stage_failed_at)
                    .get(&e3_id)
                    .is_some_and(|at| at.elapsed() < STAGE_RETRY);
                if !waiting {
                    match self.complete_pending(cover, e3_id).await {
                        Ok(_) => {
                            lock(&cover.stage_failed_at).remove(&e3_id);
                        }
                        Err(error) => {
                            lock(&cover.stage_failed_at).insert(e3_id, Instant::now());
                            if cover.should_log(e3_id, "stage", 0, STAGE_LOG_REPEAT) {
                                warn!("[e3_id={e3_id}] Could not stage the held aggregate ciphertext; retrying every {STAGE_RETRY:?}: {error:#}");
                            }
                        }
                    }
                }
            }
            CoverState::Halted { until, .. } => {
                if now >= *until {
                    cover.update_if(e3_id, record.root, record.n, CoverState::Tracking)?;
                }
            }
            CoverState::AwaitingSeal if cover.prover.is_some() => {
                // The worker of this host was configured since: it proves the round.
                cover.update_if(e3_id, record.root, record.n, CoverState::Tracking)?;
            }
            CoverState::AwaitingSeal => {
                self.watch_ranges(cover, e3_id, record.n);
                let posting = self.remote_posting();
                if posting.is_some_and(|posting| {
                    posting
                        .has_unproven_alternates(e3_id, record.n)
                        .unwrap_or(true)
                }) {
                    // A re-post is not proven yet: the ranges, and so the journal, may still change.
                    cover.update_if(e3_id, record.root, record.n, CoverState::Tracking)?;
                    return Ok(());
                }
                // The input can stop being coverable while it waits: look again now and then.
                if cover.should_log(e3_id, "seal_recheck", 0, SEAL_RECHECK) {
                    match self
                        .prepare_for_pass(cover, e3_id, record.root, record.n)
                        .await
                    {
                        Err(PrepareError::Halt(reason)) => {
                            Self::halt(cover, e3_id, record.root, record.n, reason)?;
                            return Ok(());
                        }
                        Err(PrepareError::NotReady(_)) => {
                            cover.update_if(e3_id, record.root, record.n, CoverState::Tracking)?;
                            return Ok(());
                        }
                        Err(PrepareError::Other(error)) => {
                            warn!("[e3_id={e3_id}] Could not check the availability input while it waits for a seal: {error:#}");
                        }
                        Ok(_) => {}
                    }
                }
                // A held output that waits for a seal is what an operator has to act on.
                if cover.should_log(e3_id, "awaiting_seal", 0, LOG_REPEAT) {
                    let held = cover
                        .pending_output(e3_id)?
                        .is_some_and(|output| !output.staged);
                    let message = format!(
                        "[e3_id={e3_id}] The availability cover waits for a seal: prove the input of \
                         GET /availability/cover-input/{e3_id} (scripts/prove-cover.sh) and POST it to \
                         /availability/cover-seal/{e3_id}"
                    );
                    if held {
                        warn!("{message}; the aggregate ciphertext is held for it");
                    } else {
                        info!("{message}");
                    }
                }
            }
            CoverState::Proving { .. } if cover.prover.is_none() => {
                // The worker of this host was given up: whoever proves it submits the seal.
                cover.update_if(e3_id, record.root, record.n, CoverState::Tracking)?;
            }
            CoverState::Proving {
                attempts,
                last_failure,
                ..
            } => {
                let due = *last_failure == 0
                    || now >= last_failure.saturating_add(backoff_seconds(*attempts));
                if due && !cover.is_running(e3_id) {
                    self.start_cover_job(cover, e3_id, &record);
                }
            }
            CoverState::Tracking => {
                if cover.is_running(e3_id) {
                    return Ok(());
                }
                let Some(posting) = self.remote_posting() else {
                    return Ok(());
                };
                match posting.availability_inputs(e3_id, record.n)? {
                    AvailabilityInputs::NotReady { missing } => {
                        if cover.should_log(e3_id, "missing", missing.len() as u64, LOG_REPEAT) {
                            info!(
                                "[e3_id={e3_id}] No availability cover yet: {} of {} input(s) lack a bridge proof",
                                missing.len(),
                                record.n
                            );
                        }
                        self.watch_ranges(cover, e3_id, record.n);
                    }
                    AvailabilityInputs::Ready(_) => {
                        self.watch_ranges(cover, e3_id, record.n);
                        if cover.prover.is_some() {
                            self.start_cover_job(cover, e3_id, &record);
                        } else if posting.has_unproven_alternates(e3_id, record.n)? {
                            if cover.should_log(e3_id, "repost_unproven", 0, LOG_REPEAT) {
                                info!(
                                    "[e3_id={e3_id}] Every input has its bridge proof, but a re-post does not yet: \
                                     the round waits for it, since its ranges can still change, before it waits for a seal"
                                );
                            }
                        } else {
                            // Wait for a seal only for an input that can be covered, and whose
                            // ranges no pending re-post can still change.
                            match self
                                .prepare_for_pass(cover, e3_id, record.root, record.n)
                                .await
                            {
                                Ok(_) => {
                                    cover.update_if(
                                        e3_id,
                                        record.root,
                                        record.n,
                                        CoverState::AwaitingSeal,
                                    )?;
                                }
                                Err(PrepareError::Halt(reason)) => {
                                    Self::halt(cover, e3_id, record.root, record.n, reason)?;
                                }
                                Err(PrepareError::NotReady(_)) => {}
                                Err(PrepareError::Other(error)) => {
                                    if cover.should_log(e3_id, "prepare", 0, LOG_REPEAT) {
                                        warn!("[e3_id={e3_id}] Could not build the availability input: {error:#}");
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Track how many ranges the round names and alert as the count approaches what L1 accepts.
    fn watch_ranges(self: &Arc<Self>, cover: &Arc<CoverPipeline>, e3_id: U256, n: u64) {
        {
            let mut watch = lock(&cover.range_watch);
            let entry = watch.entry(e3_id).or_insert(RangeWatch {
                checked: None,
                alerted: None,
            });
            if entry
                .checked
                .is_some_and(|at| at.elapsed() < RANGE_CHECK_INTERVAL)
            {
                return;
            }
            entry.checked = Some(Instant::now());
        }
        let Some(posting) = self.remote_posting() else {
            return;
        };
        let counts = match posting.range_counts(e3_id, n) {
            Ok(counts) => counts,
            Err(error) => {
                warn!("[e3_id={e3_id}] Could not count the cover's ranges: {error:#}");
                return;
            }
        };
        let Some(level) = cover.alerts.level(counts.projected) else {
            return;
        };
        if level >= RangeAlert::Critical {
            self.start_consolidation(cover, e3_id, n, counts);
        }
        let mut watch = lock(&cover.range_watch);
        let Some(entry) = watch.get_mut(&e3_id) else {
            return;
        };
        if entry
            .alerted
            .is_some_and(|(held, at)| held >= level && at.elapsed() < ALERT_REPEAT)
        {
            return;
        }
        entry.alerted = Some((level, Instant::now()));
        let message = format!(
            "[e3_id={e3_id}] The availability cover names {} VectorX range(s) now and is projected to name {}; \
             the program accepts at most {MAX_COVER_RANGES}. Past that the round cannot be published: \
             consolidate by re-posting the leaves of the sparsest ranges",
            counts.distinct, counts.projected
        );
        match level {
            RangeAlert::Warning => warn!("{message}"),
            RangeAlert::Critical => error!("CRITICAL {message}"),
            RangeAlert::Page => error!("PAGE {message}"),
        }
        alerts::raise(
            match level {
                RangeAlert::Warning => alerts::Severity::Warning,
                RangeAlert::Critical => alerts::Severity::Critical,
                RangeAlert::Page => alerts::Severity::Page,
            },
            "cover_ranges",
            Some(&e3_id.to_string()),
            &format!(
                "{} VectorX range(s) now, projected {}; the program accepts at most {MAX_COVER_RANGES}",
                counts.distinct, counts.projected
            ),
        );
    }

    /// Re-post the leaves of the sparsest ranges in the background, enough to bring the count back
    /// under the critical level, if the operator allows it (`AVAIL_CONSOLIDATE_RANGES`).
    fn start_consolidation(
        self: &Arc<Self>,
        cover: &Arc<CoverPipeline>,
        e3_id: U256,
        n: u64,
        counts: RangeCounts,
    ) {
        if !cover.consolidate || !lock(&cover.consolidating).insert(e3_id) {
            return;
        }
        // Down to just under the critical level, and a few ranges more for the ones the re-posts
        // themselves open.
        let eliminate = counts
            .distinct
            .saturating_sub(cover.alerts.critical)
            .saturating_add(1 + CONSOLIDATION_MARGIN);
        let service = Arc::clone(self);
        let cover = Arc::clone(cover);
        tokio::spawn(async move {
            match service.repost_for_consolidation(e3_id, n, eliminate).await {
                Ok(0) => {}
                Ok(posted) => warn!(
                    "[e3_id={e3_id}] Re-posted {posted} input(s) to consolidate the cover's ranges \
                     ({} now, {eliminate} to go)",
                    counts.distinct
                ),
                Err(error) => {
                    warn!("[e3_id={e3_id}] Could not consolidate the cover's ranges: {error:#}")
                }
            }
            lock(&cover.consolidating).remove(&e3_id);
        });
    }

    fn start_cover_job(
        self: &Arc<Self>,
        cover: &Arc<CoverPipeline>,
        e3_id: U256,
        record: &CoverRecord,
    ) {
        if lock(&cover.job_failed_at)
            .get(&e3_id)
            .is_some_and(|at| at.elapsed() < JOB_RETRY)
        {
            return;
        }
        if !cover.begin(e3_id) {
            return;
        }
        let service = Arc::clone(self);
        let cover = Arc::clone(cover);
        let (root, n) = (record.root, record.n);
        tokio::spawn(async move {
            let result = service.cover_job(&cover, e3_id, root, n).await;
            cover.end(e3_id);
            if let Err(error) = result {
                lock(&cover.job_failed_at).insert(e3_id, Instant::now());
                error!("[e3_id={e3_id}] The availability cover job failed: {error:#}");
            }
        });
    }

    /// Build what the cover of a round is proved over from its current state: L1's root and count,
    /// the leaves with their bridge proofs, the guest's input and journal, and the ranges VectorX
    /// holds. Everything the guest would refuse, and a round past the range cap, is `Halt`.
    async fn prepare(
        &self,
        cover: &CoverPipeline,
        e3_id: U256,
        root: [u8; 32],
        n: u64,
    ) -> Result<Prepared, PrepareError> {
        // L1 is the authority on the root and count. A record that disagrees is stale.
        let (l1_root, l1_n) = cover.chain.round(e3_id).await?;
        if l1_root != root || l1_n != n {
            return Err(PrepareError::Halt(format!(
                "the recorded input root or count differs from the program's (recorded {} over {n}, program {} over {l1_n})",
                alloy::hex::encode_prefixed(root),
                alloy::hex::encode_prefixed(l1_root)
            )));
        }
        let Some(posting) = self.remote_posting() else {
            return Err(PrepareError::NotReady(Vec::new()));
        };
        let leaves = match posting.availability_inputs(e3_id, n)? {
            AvailabilityInputs::Ready(leaves) => leaves,
            AvailabilityInputs::NotReady { missing } => {
                return Err(PrepareError::NotReady(missing))
            }
        };
        let (chain_id, program) = (cover.chain_id, cover.program);
        let built = match tokio::task::spawn_blocking(move || {
            build_cover(chain_id, program, e3_id, root, n, &leaves)
        })
        .await
        .map_err(anyhow::Error::from)?
        {
            Ok(built) => built,
            Err(Unbuildable::TooManyRanges(ranges)) => {
                return Err(PrepareError::Halt(format!(
                    "the cover names {ranges} VectorX ranges and the program accepts at most {MAX_COVER_RANGES}"
                )));
            }
            Err(Unbuildable::Inconsistent(reason)) => return Err(PrepareError::Halt(reason)),
        };
        let ranges = match resolve_ranges(cover.chain.as_ref(), &built).await? {
            Ok(ranges) => ranges,
            Err(failure) => {
                // The posts of the offending ranges are asked of the bridge again: a proof VectorX
                // does not back is not kept for good.
                let offending: HashSet<[u8; 32]> = failure.offending.iter().copied().collect();
                match posting.demote_ranges(e3_id, n, &offending) {
                    Ok(0) => {}
                    Ok(dropped) => warn!(
                        "[e3_id={e3_id}] {dropped} bridge proof(s) under {} range(s) VectorX does not back are asked for again",
                        offending.len()
                    ),
                    Err(error) => warn!("[e3_id={e3_id}] Could not demote the proofs of the offending ranges: {error:#}"),
                }
                return Err(PrepareError::Halt(failure.reason));
            }
        };
        Ok(Prepared {
            journal_sha256: Sha256::digest(built.journal).into(),
            input_sha256: Sha256::digest(&built.input).into(),
            built,
            ranges,
            root,
            n,
        })
    }

    /// `prepare` for the pass: the cached input, or one built here without taking the build slot
    /// that serves the public routes, so that requests cannot starve the state machine.
    async fn prepare_for_pass(
        &self,
        cover: &CoverPipeline,
        e3_id: U256,
        root: [u8; 32],
        n: u64,
    ) -> Result<Arc<Prepared>, PrepareError> {
        if let Some(held) = cover.cached_prepared(e3_id, root, n) {
            return Ok(held);
        }
        let prepared = Arc::new(self.prepare(cover, e3_id, root, n).await?);
        cover.remember_prepared(e3_id, &prepared);
        Ok(prepared)
    }

    /// `prepare`, remembered for a short while and built by one caller at a time.
    async fn prepare_cached(
        &self,
        cover: &CoverPipeline,
        e3_id: U256,
        root: [u8; 32],
        n: u64,
    ) -> Result<Arc<Prepared>, PrepareError> {
        if let Some(held) = cover.cached_prepared(e3_id, root, n) {
            return Ok(held);
        }
        let _building = cover
            .build_slot
            .acquire()
            .await
            .map_err(anyhow::Error::from)?;
        // Another caller may have built it while this one waited.
        if let Some(held) = cover.cached_prepared(e3_id, root, n) {
            return Ok(held);
        }
        let prepared = Arc::new(self.prepare(cover, e3_id, root, n).await?);
        cover.remember_prepared(e3_id, &prepared);
        Ok(prepared)
    }

    /// Record that no cover can be built for the round now; it is looked at again later.
    fn halt(
        cover: &CoverPipeline,
        e3_id: U256,
        root: [u8; 32],
        n: u64,
        reason: String,
    ) -> anyhow::Result<()> {
        error!("[e3_id={e3_id}] FATAL: no availability cover can be built now: {reason}");
        alerts::raise(
            alerts::Severity::Page,
            "cover_halted",
            Some(&e3_id.to_string()),
            &format!("no availability cover can be built now: {reason}"),
        );
        cover.update_if(
            e3_id,
            root,
            n,
            CoverState::Halted {
                reason,
                until: wall_clock_seconds() + HALT_RETRY_SECONDS,
            },
        )?;
        Ok(())
    }

    /// Build, check and prove the cover of one round with the worker of this host. Every outcome
    /// that is not a failure to reach something is recorded.
    async fn cover_job(
        &self,
        cover: &CoverPipeline,
        e3_id: U256,
        root: [u8; 32],
        n: u64,
    ) -> anyhow::Result<()> {
        let Some(prover) = &cover.prover else {
            return Ok(());
        };
        let prepared = match self.prepare(cover, e3_id, root, n).await {
            Ok(prepared) => prepared,
            Err(PrepareError::NotReady(_)) => return Ok(()),
            Err(PrepareError::Halt(reason)) => {
                Self::halt(cover, e3_id, root, n, reason)?;
                return Ok(());
            }
            Err(PrepareError::Other(error)) => return Err(error),
        };
        let Prepared {
            built,
            ranges,
            journal_sha256,
            ..
        } = prepared;

        let (attempts, previous_failure) = match cover.record(e3_id)? {
            Some(CoverRecord {
                state:
                    CoverState::Proving {
                        attempts,
                        last_failure,
                        ..
                    },
                ..
            }) => (attempts, last_failure),
            _ => (0, 0),
        };
        let attempts = attempts + 1;
        if !cover.update_if(
            e3_id,
            root,
            n,
            CoverState::Proving {
                attempts,
                last_failure: previous_failure,
                last_error: None,
            },
        )? {
            return Ok(());
        }
        let permit = Arc::clone(&cover.prover_slot).acquire_owned().await?;
        info!(
            "[e3_id={e3_id}] Proving the availability cover over {n} input(s), {} range(s) (attempt {attempts})",
            ranges.len()
        );
        let proved = prover.prove(built.input, built.journal).await;
        drop(permit);
        // A seal submitted meanwhile made the cover ready: what this worker returns is not needed.
        if cover.ready(e3_id)?.is_some() {
            info!(
                "[e3_id={e3_id}] The availability cover was made ready by a submitted seal while this host \
                 proved it; the worker's result ({}) is dropped",
                if proved.is_ok() { "a seal" } else { "a failure" }
            );
            return Ok(());
        }
        // A seal is stored only once the program's own receipt verifier accepts it for this journal:
        // otherwise a bad one would sit as a ready cover until the output arrives and could not be
        // published.
        let outcome = match proved {
            Ok(seal) if !seal.is_empty() => {
                // The proof took hours: when the node cannot be asked, ask again rather than prove again.
                let mut asked = 0;
                let check = loop {
                    match cover.chain.verify_seal(&seal, journal_sha256).await {
                        Ok(check) => break check,
                        Err(_) if cover.ready(e3_id)?.is_some() => return Ok(()),
                        Err(error) => {
                            asked += 1;
                            if asked >= SEAL_CHECK_ATTEMPTS {
                                return Err(error.context("the proven seal could not be checked"));
                            }
                            warn!("[e3_id={e3_id}] Could not check the proven seal with the node ({asked}/{SEAL_CHECK_ATTEMPTS}); asking again: {error:#}");
                            tokio::time::sleep(SEAL_CHECK_RETRY).await;
                        }
                    }
                };
                match check {
                    SealCheck::Accepted => Ok(seal),
                    SealCheck::Refused(reason) => Err(format!(
                        "the program's receipt verifier refuses the seal: {reason}"
                    )),
                }
            }
            Ok(_) => Err("the worker returned an empty seal".to_owned()),
            Err(error) => Err(format!("{error:#}")),
        };
        let seal = match outcome {
            Ok(seal) => seal,
            Err(reason) => {
                if cover.ready(e3_id)?.is_some() {
                    info!("[e3_id={e3_id}] The cover is ready from a submitted seal; the worker's failure is not an alert: {reason}");
                    return Ok(());
                }
                cover.update_if(
                    e3_id,
                    root,
                    n,
                    CoverState::Proving {
                        attempts,
                        last_failure: wall_clock_seconds(),
                        last_error: Some(reason.clone()),
                    },
                )?;
                error!(
                    "[e3_id={e3_id}] ALERT: proving the availability cover failed (attempt {attempts}): {reason}"
                );
                alerts::raise(
                    alerts::Severity::Critical,
                    "cover_prove_failed",
                    Some(&e3_id.to_string()),
                    &format!(
                        "proving the availability cover failed (attempt {attempts}): {reason}"
                    ),
                );
                anyhow::bail!("the availability cover proof failed");
            }
        };
        if cover.update_if(
            e3_id,
            root,
            n,
            CoverState::Ready(ReadyCover::new(seal, ranges, journal_sha256)),
        )? {
            info!("[e3_id={e3_id}] The availability cover is ready");
        } else if cover.ready(e3_id)?.is_some() {
            info!("[e3_id={e3_id}] The cover became ready from a submitted seal first; the worker's seal is dropped");
        } else {
            warn!(
                "[e3_id={e3_id}] The input root of the round changed while its cover was proving; the \
                 proof is for the old root and is dropped"
            );
        }
        Ok(())
    }

    // -- the input and the seal of a cover that is proved elsewhere ----------------------------------

    /// The root and count a round's cover is for, or why there is none to ask about.
    fn cover_target(
        &self,
        e3_id: U256,
    ) -> Result<(Arc<CoverPipeline>, CoverRecord), CoverAccessError> {
        let Some(cover) = self.cover.clone() else {
            return Err(CoverAccessError::Unavailable);
        };
        match cover.record(e3_id).map_err(CoverAccessError::Failed)? {
            None => Err(CoverAccessError::NotReady {
                reason: "the L1 input root of the round is not known to this server yet".to_owned(),
                missing: Vec::new(),
            }),
            Some(record) if matches!(record.state, CoverState::NotRequired) => {
                Err(CoverAccessError::Unavailable)
            }
            Some(record) => Ok((cover, record)),
        }
    }

    async fn prepared_for(
        &self,
        e3_id: U256,
    ) -> Result<(Arc<CoverPipeline>, CoverRecord, Arc<Prepared>), CoverAccessError> {
        let (cover, record) = self.cover_target(e3_id)?;
        match self
            .prepare_cached(&cover, e3_id, record.root, record.n)
            .await
        {
            Ok(prepared) => Ok((cover, record, prepared)),
            Err(PrepareError::NotReady(missing)) => Err(CoverAccessError::NotReady {
                reason: format!(
                    "{} of {} input(s) lack a bridge proof",
                    missing.len().max(1),
                    record.n
                ),
                missing: missing.into_iter().take(MAX_MISSING_LISTED).collect(),
            }),
            Err(PrepareError::Halt(reason)) => Err(CoverAccessError::Blocked(reason)),
            Err(PrepareError::Other(error)) => Err(CoverAccessError::Failed(error)),
        }
    }

    /// What a party that proves the cover of a round proves: the input of guest B and the journal it
    /// must reveal, built from the round as it stands.
    pub async fn cover_input(&self, e3_id: U256) -> Result<CoverInputView, CoverAccessError> {
        let (cover, record, prepared) = self.prepared_for(e3_id).await?;
        Ok(CoverInputView {
            e3_id: e3_id.to_string(),
            chain_id: cover.chain_id,
            program: alloy::hex::encode_prefixed(cover.program),
            input_root: alloy::hex::encode_prefixed(record.root),
            num_inputs: record.n,
            exe_commit: cover.exe_commit.clone(),
            journal: alloy::hex::encode_prefixed(prepared.built.journal),
            journal_sha256: alloy::hex::encode_prefixed(prepared.journal_sha256),
            input_bytes: prepared.built.input.len(),
            input_sha256: alloy::hex::encode_prefixed(prepared.input_sha256),
            ranges: prepared
                .ranges
                .iter()
                .map(|(range_hash, commitment)| RangeView {
                    range_hash: alloy::hex::encode_prefixed(range_hash),
                    commitment: alloy::hex::encode_prefixed(commitment),
                })
                .collect(),
        })
    }

    /// The guest's input as the worker reads it (`write_items` framing), for the round as it stands.
    pub async fn cover_input_bytes(&self, e3_id: U256) -> Result<Arc<Prepared>, CoverAccessError> {
        Ok(self.prepared_for(e3_id).await?.2)
    }

    /// A seal for the cover of a round, from anyone. It is stored as the cover only if the program's
    /// receipt verifier accepts it for the journal that the round's current state gives, so a seal
    /// for an older input, another round or another guest is refused, and a seal cannot make a
    /// cover that L1 would not accept.
    pub async fn submit_cover_seal(
        &self,
        e3_id: U256,
        seal: &[u8],
    ) -> Result<SealAccepted, CoverAccessError> {
        if seal.is_empty() || seal.len() > MAX_SEAL_BYTES {
            return Err(CoverAccessError::BadSeal(format!(
                "a seal is between 1 and {MAX_SEAL_BYTES} bytes"
            )));
        }
        let (cover, record) = self.cover_target(e3_id)?;
        if cover
            .ready(e3_id)
            .map_err(CoverAccessError::Failed)?
            .is_some()
        {
            return Ok(SealAccepted {
                already_ready: true,
                staged: false,
            });
        }
        // The input is rebuilt and the node is asked for each seal that gets this far.
        let Ok(_slot) = cover.seal_slots.try_acquire() else {
            return Err(CoverAccessError::Busy);
        };
        let (_, _, prepared) = self.prepared_for(e3_id).await?;
        match cover
            .chain
            .verify_seal(seal, prepared.journal_sha256)
            .await
            .map_err(CoverAccessError::Failed)?
        {
            SealCheck::Accepted => {}
            SealCheck::Refused(reason) => {
                warn!("[e3_id={e3_id}] A submitted seal was refused by the receipt verifier: {reason}");
                return Err(CoverAccessError::BadSeal(
                    "the program's receipt verifier refuses this seal for the round's current input".to_owned(),
                ));
            }
        }
        let stored = cover
            .update_if(
                e3_id,
                record.root,
                record.n,
                CoverState::Ready(ReadyCover::new(
                    seal.to_vec(),
                    prepared.ranges.clone(),
                    prepared.journal_sha256,
                )),
            )
            .map_err(CoverAccessError::Failed)?;
        if !stored {
            // Another seal (or the worker of this host) made the cover ready first.
            if cover
                .ready(e3_id)
                .map_err(CoverAccessError::Failed)?
                .is_some()
            {
                return Ok(SealAccepted {
                    already_ready: true,
                    staged: false,
                });
            }
            return Err(CoverAccessError::Blocked(
                "the round's input root changed; fetch its input again".to_owned(),
            ));
        }
        info!("[e3_id={e3_id}] The availability cover is ready (a seal was submitted)");
        let staged = self
            .complete_pending(&cover, e3_id)
            .await
            .unwrap_or_else(|error| {
                warn!("[e3_id={e3_id}] Could not stage the held output yet: {error:#}");
                false
            });
        Ok(SealAccepted {
            already_ready: false,
            staged,
        })
    }
}

/// What a cover is proved over, for a round as it stood.
pub struct Prepared {
    built: Built,
    /// `(rangeHash, commitment)`, ascending by commitment.
    ranges: Vec<([u8; 32], [u8; 32])>,
    journal_sha256: [u8; 32],
    input_sha256: [u8; 32],
    root: [u8; 32],
    n: u64,
}

impl Prepared {
    /// The guest's input, `write_items`-framed.
    pub fn input(&self) -> &[u8] {
        &self.built.input
    }
}

enum PrepareError {
    /// Leaves without a bridge proof (or none to ask about).
    NotReady(Vec<u64>),
    /// The inputs cannot be a cover of the round, or it names too many ranges.
    Halt(String),
    Other(anyhow::Error),
}

impl<E: Into<anyhow::Error>> From<E> for PrepareError {
    fn from(error: E) -> Self {
        Self::Other(error.into())
    }
}

/// How many missing indices an answer lists.
const MAX_MISSING_LISTED: usize = 32;

/// Why a cover's input or seal cannot be served.
#[derive(Debug)]
pub enum CoverAccessError {
    /// This server proves no cover for the round (the program enforces none, or the round has no
    /// inputs).
    Unavailable,
    /// Not yet: the root is not on L1 or recorded, or leaves lack a bridge proof.
    NotReady {
        reason: String,
        missing: Vec<u64>,
    },
    /// The round's inputs cannot be covered now, or its root changed.
    Blocked(String),
    /// The seal is not one the program accepts for the round.
    BadSeal(String),
    /// Other seals are being checked.
    Busy,
    Failed(anyhow::Error),
}

/// What `GET /availability/cover-input/{e3}` serves.
#[derive(Debug, Serialize)]
pub struct CoverInputView {
    pub e3_id: String,
    pub chain_id: u64,
    pub program: String,
    pub input_root: String,
    pub num_inputs: u64,
    /// The execution commitment of guest B that this release pins: the executable that proves must
    /// have it.
    pub exe_commit: String,
    /// The 288 bytes the guest reveals the digest of.
    pub journal: String,
    pub journal_sha256: String,
    /// The size and digest of the input that `GET /availability/cover-input/{e3}/input` serves.
    pub input_bytes: usize,
    pub input_sha256: String,
    /// What L1 will be given with the seal.
    pub ranges: Vec<RangeView>,
}

#[derive(Debug, Serialize)]
pub struct RangeView {
    pub range_hash: String,
    pub commitment: String,
}

/// The answer to an accepted seal.
#[derive(Debug, Serialize)]
pub struct SealAccepted {
    /// The cover was ready already; this seal changed nothing.
    pub already_ready: bool,
    /// The held output was staged by this submission.
    pub staged: bool,
}

fn cover_label(state: &CoverState) -> &'static str {
    match state {
        CoverState::NotRequired => "not_required",
        CoverState::Tracking => "tracking",
        CoverState::AwaitingSeal => "awaiting_seal",
        CoverState::Halted { .. } => "halted",
        CoverState::Proving { .. } => "proving",
        CoverState::Ready(_) => "ready",
    }
}

// -- the real worker and chain ------------------------------------------------------------------

/// `interfold-openvm-prover prove`, one process per proof so that a failed proof cannot take the
/// service down.
pub(super) struct WorkerProver {
    pub(super) bin: PathBuf,
    pub(super) cuda_bin: Option<PathBuf>,
    pub(super) config: PathBuf,
    pub(super) timeout: Duration,
    /// One directory per proof, each with the worker's pid file, so that a restarted server finds
    /// what a stopped one left (`clean_stale_work`).
    pub(super) work_dir: PathBuf,
}

struct WorkDir(PathBuf);

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const PID_FILE: &str = "worker.pid";

/// Kill the process group of a worker: the worker and anything it started. A system call, not a
/// `kill` binary, which a minimal image does not have.
fn kill_group(pid: u32) {
    let Ok(pid) = i32::try_from(pid) else {
        return;
    };
    if pid > 1 {
        // SAFETY: `kill` takes plain integers and has no memory effects.
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        }
    }
}

/// Whether `pid` is a process running `bin`: a pid from a file can have been reused. Linux reads
/// `/proc/<pid>/cmdline`, which every image has; other systems (a development machine) ask `ps`.
fn is_worker(pid: u32, bin: &str) -> bool {
    #[cfg(target_os = "linux")]
    {
        std::fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|cmdline| {
            String::from_utf8_lossy(&cmdline)
                .replace('\0', " ")
                .contains(bin)
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        std::process::Command::new("ps")
            .args(["-p", &pid.to_string(), "-o", "args="])
            .output()
            .is_ok_and(|output| String::from_utf8_lossy(&output.stdout).contains(bin))
    }
}

/// Stop the workers that a previous process of this server left running and remove their
/// directories. Without this a restart would start a second proof beside the first on the same GPU
/// (a killed server does not take its worker along), and the directories of a crash would stay.
pub(super) fn clean_stale_work(work_dir: &std::path::Path) -> anyhow::Result<()> {
    std::fs::create_dir_all(work_dir)?;
    for entry in std::fs::read_dir(work_dir)? {
        let path = entry?.path();
        if let Ok(pidfile) = std::fs::read_to_string(path.join(PID_FILE)) {
            let mut lines = pidfile.lines();
            if let (Some(Ok(pid)), Some(bin)) = (
                lines.next().map(str::parse::<u32>),
                lines.next().filter(|bin| !bin.is_empty()),
            ) {
                if is_worker(pid, bin) {
                    warn!("Stopping the availability worker (pid {pid}) that a previous process left running");
                    kill_group(pid);
                }
            }
        }
        let _ = std::fs::remove_dir_all(&path);
    }
    Ok(())
}

impl WorkerProver {
    async fn binary(&self) -> &PathBuf {
        if let Some(cuda) = &self.cuda_bin {
            let working = tokio::process::Command::new(cuda)
                .arg("probe")
                .output()
                .await
                .is_ok_and(|output| output.status.success());
            if working {
                return cuda;
            }
            warn!(
                "The CUDA worker found no working GPU; proving the availability cover on the CPU"
            );
        }
        &self.bin
    }
}

#[async_trait]
impl CoverProver for WorkerProver {
    async fn prove(&self, input: Vec<u8>, journal: [u8; JOURNAL_LEN]) -> anyhow::Result<Vec<u8>> {
        static JOBS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = self.work_dir.join(format!(
            "job-{}-{}",
            std::process::id(),
            JOBS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        tokio::fs::create_dir_all(&dir).await?;
        let dir = WorkDir(dir);
        let (input_path, journal_path, seal_path) = (
            dir.0.join("input.bin"),
            dir.0.join("journal.bin"),
            dir.0.join("seal.bin"),
        );
        tokio::fs::write(&input_path, &input).await?;
        drop(input);
        tokio::fs::write(&journal_path, journal).await?;
        let bin = self.binary().await;
        let mut command = tokio::process::Command::new(bin);
        command
            .arg("prove")
            .arg(&self.config)
            .arg(&input_path)
            .arg(&journal_path)
            .arg(&seal_path)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            // Its own process group, so that the worker and its children can be stopped together.
            .process_group(0)
            .kill_on_drop(true);
        let child = command.spawn()?;
        let pid = child
            .id()
            .ok_or_else(|| anyhow::anyhow!("the worker exited at once"))?;
        tokio::fs::write(dir.0.join(PID_FILE), format!("{pid}\n{}", bin.display())).await?;
        let output = match tokio::time::timeout(self.timeout, child.wait_with_output()).await {
            Ok(output) => output?,
            Err(_) => {
                kill_group(pid);
                anyhow::bail!("the worker did not finish within {:?}", self.timeout);
            }
        };
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let tail: String = stderr
                .chars()
                .rev()
                .take(2_000)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            anyhow::bail!("the worker failed ({}): {tail}", output.status);
        }
        Ok(tokio::fs::read(&seal_path).await?)
    }
}

/// The program and VectorX, read over HTTP.
pub(super) struct L1Chain {
    pub(super) receipt_verifier: Address,
    pub(super) image_id: B256,
    pub(super) http_rpc_url: String,
    pub(super) private_key: String,
    pub(super) program: Address,
    pub(super) vectorx: Address,
}

/// The selector of `CoverMissing()`: the proof ends after the compute tuple.
fn cover_missing_selector() -> [u8; 4] {
    keccak256("CoverMissing()")[..4]
        .try_into()
        .expect("four bytes")
}

/// The first four bytes of the data a contract call reverted with.
fn revert_selector(error: &eyre::Report) -> Option<[u8; 4]> {
    let alloy::contract::Error::TransportError(alloy::transports::RpcError::ErrorResp(payload)) =
        error.downcast_ref::<alloy::contract::Error>()?
    else {
        return None;
    };
    payload.as_revert_data()?.get(..4)?.try_into().ok()
}

impl L1Chain {
    async fn crisp(&self) -> anyhow::Result<CRISPContract> {
        CRISPContract::new(
            &self.http_rpc_url,
            &self.private_key,
            &self.program.to_string(),
        )
        .await
        .map_err(from_eyre)
    }
}

#[async_trait]
impl CoverChain for L1Chain {
    async fn range_commitment(&self, range_hash: [u8; 32]) -> anyhow::Result<[u8; 32]> {
        let provider = rpc::http_provider(&self.http_rpc_url).map_err(from_eyre)?;
        Ok(IVectorxCommitments::new(self.vectorx, provider)
            .dataRootCommitments(range_hash.into())
            .call()
            .await?
            .0)
    }

    async fn round(&self, e3_id: U256) -> anyhow::Result<([u8; 32], u64)> {
        let provider = rpc::http_provider(&self.http_rpc_url).map_err(from_eyre)?;
        let round = ICoverProgram::new(self.program, provider)
            .getRound(e3_id)
            .call()
            .await?;
        Ok((
            round.inputRoot.to_be_bytes(),
            u64::try_from(round.numInputs).map_err(|_| {
                anyhow::anyhow!("the program's input count does not fit in 64 bits")
            })?,
        ))
    }

    async fn check_compute_proof(
        &self,
        e3_id: U256,
        ciphertext_hash: B256,
        commitment: B256,
        proof: Vec<u8>,
    ) -> anyhow::Result<ProofCheck> {
        match self
            .crisp()
            .await?
            .validate_compute_output(e3_id, ciphertext_hash, commitment, Bytes::from(proof))
            .await
        {
            Ok(()) => Ok(ProofCheck::Accepted),
            Err(error) if revert_selector(&error) == Some(cover_missing_selector()) => {
                Ok(ProofCheck::CoverRequired)
            }
            Err(error) => Err(from_eyre(error)),
        }
    }

    async fn verify_seal(
        &self,
        seal: &[u8],
        journal_digest: [u8; 32],
    ) -> anyhow::Result<SealCheck> {
        let provider = rpc::http_provider(&self.http_rpc_url).map_err(from_eyre)?;
        match IAvailReceiptVerifier::new(self.receipt_verifier, provider)
            .verify(
                alloy::primitives::Bytes::copy_from_slice(seal),
                self.image_id,
                journal_digest.into(),
            )
            .call()
            .await
        {
            Ok(_) => Ok(SealCheck::Accepted),
            Err(error) if is_execution_revert(&error) => Ok(SealCheck::Refused(error.to_string())),
            Err(error) => Err(error.into()),
        }
    }

    async fn validate_output(
        &self,
        e3_id: U256,
        ciphertext_hash: B256,
        commitment: B256,
        proof: Vec<u8>,
    ) -> anyhow::Result<()> {
        self.crisp()
            .await?
            .validate_compute_output(e3_id, ciphertext_hash, commitment, Bytes::from(proof))
            .await
            .map_err(from_eyre)
    }
}

// -- startup ------------------------------------------------------------------------------------

/// What the start of an instance whose program enforces the cover must have been given.
pub(super) struct CoverStartup<'a> {
    pub(super) release_at_deadline: bool,
    pub(super) prover_bin: Option<&'a str>,
    pub(super) prover_bin_cuda: Option<&'a str>,
    pub(super) prover_config: Option<&'a str>,
    pub(super) exe_commit_pin: Option<&'a str>,
}

/// The worker's identity of guest B, from its configuration (`app_commit.app_exe_commit`).
fn configured_exe_commit(config_path: &str) -> anyhow::Result<String> {
    let config: serde_json::Value = serde_json::from_slice(
        &std::fs::read(config_path)
            .map_err(|error| anyhow::anyhow!("COVER_PROVER_CONFIG cannot be read: {error}"))?,
    )
    .map_err(|error| anyhow::anyhow!("COVER_PROVER_CONFIG is not JSON: {error}"))?;
    config["app_commit"]["app_exe_commit"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| anyhow::anyhow!("COVER_PROVER_CONFIG has no app_commit.app_exe_commit"))
}

fn same_commit(left: &str, right: &str) -> bool {
    let strip = |value: &str| value.trim().trim_start_matches("0x").to_lowercase();
    strip(left) == strip(right)
}

/// Where guest B is proved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CoverProverMode {
    /// A worker on this host (`COVER_PROVER_BIN`): it needs about 37 GB, which a development host
    /// can have.
    Local,
    /// Nobody on this host: whoever proves the input (`GET /availability/cover-input`, a machine
    /// with the memory and the keys) submits the seal (`POST /availability/cover-seal`).
    Submitted,
}

/// Refuse the settings under which a cover-enforcing program cannot be served: the gate released at
/// the deadline (the cover cannot exist without every post), no pin of the guest this release
/// proves, or a local worker configured for another guest. Returns where the guest is proved and
/// the pinned commitment.
pub(super) fn check_cover_startup(
    startup: &CoverStartup<'_>,
) -> anyhow::Result<(CoverProverMode, String)> {
    anyhow::ensure!(
        !startup.release_at_deadline,
        "AVAIL_GATE_RELEASE_AT_DEADLINE=true cannot be used with a program that enforces Avail availability on L1 \
         (availImageId() != 0): without every post there is no cover, so releasing the computation only \
         produces an output the program refuses"
    );
    let pin = required(startup.exe_commit_pin, "COVER_EXE_COMMIT")?;
    if startup.prover_bin.is_none()
        && startup.prover_bin_cuda.is_none()
        && startup.prover_config.is_none()
    {
        return Ok((CoverProverMode::Submitted, pin.to_owned()));
    }
    let bin = required(startup.prover_bin, "COVER_PROVER_BIN")?;
    anyhow::ensure!(
        std::path::Path::new(bin).is_file(),
        "COVER_PROVER_BIN is not a file"
    );
    let config = required(startup.prover_config, "COVER_PROVER_CONFIG")?;
    let configured = configured_exe_commit(config)?;
    anyhow::ensure!(
        same_commit(&configured, pin),
        "the worker configuration is for execution commitment {configured}, but this release pins {pin} \
         for the availability guest"
    );
    Ok((CoverProverMode::Local, pin.to_owned()))
}

/// Whether a failed contract call is the EVM's own revert (a contract without the function, say),
/// not a node or transport failure.
fn is_execution_revert(error: &alloy::contract::Error) -> bool {
    match error {
        alloy::contract::Error::TransportError(alloy::transports::RpcError::ErrorResp(payload)) => {
            payload.as_revert_data().is_some() || payload.message.to_lowercase().contains("revert")
        }
        _ => false,
    }
}

const STARTUP_ATTEMPTS: u32 = 5;

/// A chain read at startup, tried again with a growing delay when the node fails; a revert is the
/// contract's answer and is returned at once.
async fn with_startup_retries<T, F, Fut>(
    what: &str,
    mut call: F,
) -> anyhow::Result<T, alloy::contract::Error>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, alloy::contract::Error>>,
{
    let mut attempt = 1;
    loop {
        match call().await {
            Err(error) if !is_execution_revert(&error) && attempt < STARTUP_ATTEMPTS => {
                warn!("Could not read {what} of the E3 program (attempt {attempt}): {error}; retrying");
                tokio::time::sleep(Duration::from_secs(1 << attempt)).await;
                attempt += 1;
            }
            result => return result,
        }
    }
}

impl AvailabilityService {
    /// Read from the program whether it enforces the availability cover, and if so check that this
    /// instance can serve it and enable the pipeline. Refuses the start otherwise.
    pub async fn with_cover(mut self, db: &Db, config: &Config) -> anyhow::Result<Self> {
        if !config.is_aztec() {
            return Ok(self);
        }
        let program: Address = config
            .e3_program_address
            .parse()
            .map_err(|error| anyhow::anyhow!("the E3 program address is invalid: {error}"))?;
        let provider = rpc::http_provider(&config.http_rpc_url).map_err(from_eyre)?;
        let contract = ICoverProgram::new(program, provider.clone());
        // A program from before the cover has no `availImageId`, and the EVM reverts the call. Any
        // other failure (a rate limit, a lagging node, no code at the address) says nothing about
        // the program, and starting without the cover against one that enforces it would lose its
        // outputs: retried, then the start is refused.
        let image_id = match with_startup_retries("availImageId()", || async {
            contract.availImageId().call().await
        })
        .await
        {
            Ok(image_id) => image_id,
            Err(error) if is_execution_revert(&error) => B256::ZERO,
            Err(error) => {
                anyhow::bail!("could not read availImageId() of the E3 program: {error}")
            }
        };
        if image_id == B256::ZERO {
            anyhow::ensure!(
                config.cover_prover_config.is_none() && config.cover_exe_commit.is_none(),
                "COVER_PROVER_CONFIG or COVER_EXE_COMMIT is set, but the E3 program does not enforce an \
                 availability cover (availImageId() is zero or absent): check E3_PROGRAM_ADDRESS"
            );
            return Ok(self);
        }
        anyhow::ensure!(
            self.is_avail() && self.remote_posting.is_some(),
            "the E3 program enforces an availability cover (availImageId() != 0), which needs DATA_AVAILABILITY_MODE=avail"
        );
        let (mode, pin) = check_cover_startup(&CoverStartup {
            release_at_deadline: config.avail_gate_release_at_deadline,
            prover_bin: config.cover_prover_bin.as_deref(),
            prover_bin_cuda: config.cover_prover_bin_cuda.as_deref(),
            prover_config: config.cover_prover_config.as_deref(),
            exe_commit_pin: config.cover_exe_commit.as_deref(),
        })?;
        let verifier = with_startup_retries("availReceiptVerifier()", || async {
            contract.availReceiptVerifier().call().await
        })
        .await?;
        let receipt_verifier = IAvailReceiptVerifier::new(verifier, provider);
        let on_chain = with_startup_retries("appExeCommit()", || async {
            receipt_verifier.appExeCommit().call().await
        })
        .await?;
        anyhow::ensure!(
            same_commit(&on_chain.to_string(), &pin),
            "the program's availability receipt verifier pins execution commitment {on_chain}, but this release pins {pin}"
        );
        let vectorx =
            with_startup_retries("vectorx()", || async { contract.vectorx().call().await }).await?;
        let prover: Option<Arc<dyn CoverProver>> = match mode {
            CoverProverMode::Submitted => None,
            CoverProverMode::Local => {
                let work_dir = std::env::current_dir()?.join("database/cover-work");
                clean_stale_work(&work_dir)?;
                Some(Arc::new(WorkerProver {
                    work_dir,
                    bin: config
                        .cover_prover_bin
                        .clone()
                        .map(PathBuf::from)
                        .unwrap_or_default(),
                    cuda_bin: config.cover_prover_bin_cuda.clone().map(PathBuf::from),
                    config: config
                        .cover_prover_config
                        .clone()
                        .map(PathBuf::from)
                        .unwrap_or_default(),
                    timeout: Duration::from_secs(
                        config
                            .cover_prove_timeout_secs
                            .unwrap_or(DEFAULT_PROVE_TIMEOUT_SECS),
                    ),
                }))
            }
        };
        let chain = L1Chain {
            receipt_verifier: verifier,
            image_id,
            http_rpc_url: config.http_rpc_url.clone(),
            private_key: config.private_key.clone(),
            program,
            vectorx,
        };
        let mut pipeline = CoverPipeline::new(
            db,
            CoverSettings {
                chain_id: config.chain_id,
                program: program.into_array(),
                prover,
                exe_commit: pin.clone(),
                chain: Arc::new(chain),
                alerts: RangeAlerts::new(
                    MAX_COVER_RANGES,
                    config
                        .avail_range_alert_percents()
                        .map_err(|error| anyhow::anyhow!("{error}"))?,
                ),
                consolidate: config.avail_consolidate_ranges,
                proof_lead_seconds: config.avail_proof_lead(),
                margin_seconds: config.avail_gate_compute_margin(),
            },
        )?;
        pipeline.blob_sync = self.blob_sync.clone();
        self.cover = Some(Arc::new(pipeline));
        info!(
            "The E3 program enforces an availability cover: {}",
            match mode {
                CoverProverMode::Local => "proving it with a worker on this host",
                CoverProverMode::Submitted => "waiting for a seal for each round (GET /availability/cover-input, POST /availability/cover-seal)",
            }
        );
        Ok(self)
    }

    /// The loop that advances the covers and stages the outputs that wait for them.
    pub(super) async fn run_cover(self: &Arc<Self>) {
        loop {
            self.cover_pass().await;
            tokio::time::sleep(remote_posting::PASS_INTERVAL).await;
        }
    }

    /// The checks Interfold will run on a complete compute proof, executed before an output is paid
    /// for on Avail.
    pub(super) async fn validate_output(
        &self,
        e3_id: U256,
        ciphertext_hash: B256,
        commitment: B256,
        proof: Bytes,
    ) -> anyhow::Result<()> {
        if let Some(cover) = &self.cover {
            return cover
                .chain
                .validate_output(e3_id, ciphertext_hash, commitment, proof.to_vec())
                .await;
        }
        self.crisp()
            .await?
            .validate_compute_output(e3_id, ciphertext_hash, commitment, proof)
            .await
            .map_err(from_eyre)
    }
}

#[cfg(test)]
mod tests {
    use super::super::remote_posting::cover_inputs_tests::seed_post;
    use super::super::remote_posting::tests::{
        forget_polls, posting_service, standing, FakeAvail, Standing, E3,
    };
    use super::super::tests::temporary_db;
    use super::*;
    use alloy::sol_types::SolValue;
    use avail_cover::synthetic::{round, Round, Spec};
    use avail_cover::verify_avail_proof;
    use crisp_remote_input::RemoteInput;
    use e3_data_availability::AvailMerkleProofInput;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    fn spec(n: u64) -> Spec {
        Spec {
            chain_id: 1,
            program: [0x11; 20],
            e3_id: E3.to_be_bytes(),
            n,
            leaves_per_block: 3,
            blocks_per_range: 4,
            data_root_depth: 11,
            seed: 0,
        }
    }

    /// The bridge proof the server would hold for `leaf`, the range hash it names, and the
    /// commitment VectorX holds for that hash. The range hash is a function of the commitment, as
    /// VectorX's is of the block range.
    fn bridge_proof(leaf: &Leaf) -> (Vec<u8>, [u8; 32], [u8; 32]) {
        let commitment = verify_avail_proof::<Host>(&leaf.ct_hash, &leaf.proof).unwrap();
        let range_hash = keccak256(commitment).0;
        let proof = &leaf.proof;
        let words = |hashes: &[[u8; 32]]| hashes.iter().map(|word| B256::from(*word)).collect();
        let encoded = AvailMerkleProofInput {
            dataRootProof: words(&proof.data_root_proof),
            leafProof: words(&proof.leaf_proof),
            rangeHash: range_hash.into(),
            dataRootIndex: U256::from(proof.data_root_index),
            blobRoot: proof.blob_root.into(),
            bridgeRoot: proof.bridge_root.into(),
            leaf: leaf.ct_hash.into(),
            leafIndex: U256::from(proof.leaf_index),
        }
        .abi_encode();
        (encoded, range_hash, commitment)
    }

    /// Store the round as the posting would hold it once every post is proven, except for the
    /// `withheld` indices, which are posted but have no proof. Returns what VectorX holds.
    fn seed_round(
        service: &AvailabilityService,
        round: &Round,
        withheld: &[usize],
    ) -> HashMap<[u8; 32], [u8; 32]> {
        let mut vectorx = HashMap::new();
        for (index, leaf) in round.leaves.iter().enumerate() {
            service
                .record_remote_leaf(&RemoteInput {
                    e3_id: E3,
                    index: index as u64,
                    slot: Address::from(leaf.slot),
                    commitment: B256::from(leaf.commitment),
                    ciphertext_hash: B256::from(leaf.ct_hash),
                    parent_index_plus_one: leaf.parent_plus_one,
                    cursor: format!("{index}-0-0"),
                })
                .unwrap();
            let (proof, range_hash, commitment) = bridge_proof(leaf);
            vectorx.insert(range_hash, commitment);
            let proven = (!withheld.contains(&index)).then_some(proof);
            seed_post(service, leaf.ct_hash, index as u32, proven);
        }
        vectorx
    }

    #[derive(Default)]
    struct StubProver {
        calls: AtomicUsize,
        jobs: Mutex<Vec<(Vec<u8>, [u8; JOURNAL_LEN])>>,
        fail_next: AtomicUsize,
        /// While set, a proof waits for it.
        gate: Mutex<Option<Arc<Notify>>>,
        entered: Notify,
    }

    impl StubProver {
        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl CoverProver for StubProver {
        async fn prove(
            &self,
            input: Vec<u8>,
            journal: [u8; JOURNAL_LEN],
        ) -> anyhow::Result<Vec<u8>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            lock(&self.jobs).push((input, journal));
            let gate = lock(&self.gate).clone();
            if let Some(gate) = gate {
                self.entered.notify_one();
                gate.notified().await;
            }
            if self.fail_next.load(Ordering::SeqCst) > 0 {
                self.fail_next.fetch_sub(1, Ordering::SeqCst);
                anyhow::bail!("the worker ran out of memory");
            }
            // 72 bytes: not a multiple of 32, so the tail's padding is exercised.
            let mut seal = Sha256::digest(journal).to_vec();
            seal.extend_from_slice(&[7; 40]);
            Ok(seal)
        }
    }

    struct StubChain {
        vectorx: Mutex<HashMap<[u8; 32], [u8; 32]>>,
        round: Mutex<([u8; 32], u64)>,
        check: Mutex<anyhow::Result<ProofCheck>>,
        validated: Mutex<Vec<Vec<u8>>>,
        /// `validate_output` fails, as an L1 read does.
        fail_validate: std::sync::atomic::AtomicBool,
        validate_attempts: AtomicUsize,
        /// `verify_seal` refuses.
        reject_seal: std::sync::atomic::AtomicBool,
        /// `verify_seal` accepts only seals of this journal digest.
        expected_digest: Mutex<Option<[u8; 32]>>,
        seals_checked: AtomicUsize,
        /// The next this many `verify_seal` calls fail, as an unreachable node does.
        seal_errors: AtomicUsize,
    }

    impl StubChain {
        fn new(vectorx: HashMap<[u8; 32], [u8; 32]>, root: [u8; 32], n: u64) -> Arc<Self> {
            Arc::new(Self {
                vectorx: Mutex::new(vectorx),
                round: Mutex::new((root, n)),
                check: Mutex::new(Ok(ProofCheck::CoverRequired)),
                validated: Mutex::default(),
                fail_validate: Default::default(),
                validate_attempts: Default::default(),
                reject_seal: Default::default(),
                expected_digest: Mutex::default(),
                seals_checked: Default::default(),
                seal_errors: Default::default(),
            })
        }
    }

    #[async_trait]
    impl CoverChain for StubChain {
        async fn range_commitment(&self, range_hash: [u8; 32]) -> anyhow::Result<[u8; 32]> {
            Ok(lock(&self.vectorx)
                .get(&range_hash)
                .copied()
                .unwrap_or_default())
        }

        async fn round(&self, _: U256) -> anyhow::Result<([u8; 32], u64)> {
            Ok(*lock(&self.round))
        }

        async fn check_compute_proof(
            &self,
            _: U256,
            _: B256,
            _: B256,
            _: Vec<u8>,
        ) -> anyhow::Result<ProofCheck> {
            match &*lock(&self.check) {
                Ok(check) => Ok(*check),
                Err(error) => Err(anyhow::anyhow!("{error}")),
            }
        }

        async fn verify_seal(
            &self,
            _: &[u8],
            journal_digest: [u8; 32],
        ) -> anyhow::Result<SealCheck> {
            if self
                .seal_errors
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                    left.checked_sub(1)
                })
                .is_ok()
            {
                anyhow::bail!("the node is down");
            }
            self.seals_checked.fetch_add(1, Ordering::SeqCst);
            let wrong =
                lock(&self.expected_digest).is_some_and(|expected| expected != journal_digest);
            Ok(if self.reject_seal.load(Ordering::SeqCst) || wrong {
                SealCheck::Refused("execution reverted".to_owned())
            } else {
                SealCheck::Accepted
            })
        }

        async fn validate_output(
            &self,
            _: U256,
            _: B256,
            _: B256,
            proof: Vec<u8>,
        ) -> anyhow::Result<()> {
            self.validate_attempts.fetch_add(1, Ordering::SeqCst);
            if self.fail_validate.load(Ordering::SeqCst) {
                anyhow::bail!("the node is down");
            }
            lock(&self.validated).push(proof);
            Ok(())
        }
    }

    fn cover_service(
        db: &Db,
        spec: &Spec,
        prover: &Arc<StubProver>,
        chain: &Arc<StubChain>,
    ) -> Arc<AvailabilityService> {
        service_with(db, spec, Some(prover), chain)
    }

    /// A service whose cover is proved elsewhere: it waits for a seal.
    fn submission_service(
        db: &Db,
        spec: &Spec,
        chain: &Arc<StubChain>,
    ) -> Arc<AvailabilityService> {
        service_with(db, spec, None, chain)
    }

    fn service_with(
        db: &Db,
        spec: &Spec,
        prover: Option<&Arc<StubProver>>,
        chain: &Arc<StubChain>,
    ) -> Arc<AvailabilityService> {
        service_with_avail(db, spec, prover, chain, &Arc::new(FakeAvail::default()))
    }

    fn service_with_avail(
        db: &Db,
        spec: &Spec,
        prover: Option<&Arc<StubProver>>,
        chain: &Arc<StubChain>,
        avail: &Arc<FakeAvail>,
    ) -> Arc<AvailabilityService> {
        let mut service = posting_service(db, &[avail]);
        service.cover = Some(Arc::new(
            CoverPipeline::new(
                db,
                CoverSettings {
                    chain_id: spec.chain_id,
                    program: spec.program,
                    prover: prover.map(|prover| Arc::clone(prover) as Arc<dyn CoverProver>),
                    chain: Arc::clone(chain) as Arc<dyn CoverChain>,
                    exe_commit: PIN.to_owned(),
                    alerts: RangeAlerts::new(MAX_COVER_RANGES, [50, 80, 100]),
                    consolidate: false,
                    proof_lead_seconds: 10_800,
                    margin_seconds: 7_200,
                },
            )
            .unwrap(),
        ));
        Arc::new(service)
    }

    /// Two passes, each followed by the jobs it started: one starts a cover, the next stages the
    /// output that waited for it.
    async fn settle(service: &Arc<AvailabilityService>) {
        for _ in 0..2 {
            service.cover_pass().await;
            let cover = service.cover.clone().unwrap();
            for _ in 0..3_000 {
                if lock(&cover.running).is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }

    fn state(service: &AvailabilityService) -> CoverState {
        service
            .cover
            .as_ref()
            .unwrap()
            .record(E3)
            .unwrap()
            .unwrap()
            .state
    }

    /// The compute guest's proof: the canonical tuple `abi.encode(bytes seal, bytes32, bytes32)`.
    fn compute_proof() -> Vec<u8> {
        (
            alloy::primitives::Bytes::from(vec![9u8; 100]),
            B256::repeat_byte(1),
            B256::repeat_byte(2),
        )
            .abi_encode_params()
    }

    const COMMITMENT: [u8; 32] = [5; 32];

    fn output_job(service: &AvailabilityService, ciphertext: &[u8]) -> Option<AvailabilityJob> {
        let id = service
            .job_id(
                b"output",
                &E3.to_string(),
                keccak256(ciphertext),
                &COMMITMENT,
            )
            .unwrap();
        service.load(&id).unwrap()
    }

    fn job_proof(job: &AvailabilityJob) -> Vec<u8> {
        match &job.kind {
            JobKind::Output { compute_proof, .. } => compute_proof.clone(),
            _ => panic!("not an output job"),
        }
    }

    /// The cover is proved over exactly the guest's input and the journal the host predicts, once;
    /// a restart that finds it keeps it.
    #[tokio::test]
    async fn a_cover_is_proved_once_and_a_restart_does_not_prove_it_again() {
        let spec = spec(20);
        let round = round(&spec);
        let db = temporary_db();
        let (prover, chain) = (
            Arc::new(StubProver::default()),
            StubChain::new(HashMap::new(), [0; 32], 0),
        );
        let service = cover_service(&db, &spec, &prover, &chain);
        *lock(&chain.vectorx) = seed_round(&service, &round, &[]);
        *lock(&chain.round) = (round.header.root, 20);
        service.note_input_root(E3, round.header.root, 20).unwrap();

        settle(&service).await;

        assert_eq!(prover.calls(), 1);
        let (input, journal_sent) = lock(&prover.jobs)[0].clone();
        let items = round.items();
        let mut expected = Vec::new();
        e3_openvm_types::write_items(&mut expected, items.iter().map(Vec::as_slice)).unwrap();
        assert_eq!(input, expected, "the worker reads the guest's items");
        let covered = cover(
            Host::new(),
            &round.header,
            round.leaves.iter().cloned().map(Ok),
        )
        .unwrap();
        assert_eq!(covered.commitments, round.commitments);
        assert_eq!(journal_sent, journal::<Host>(&round.header, &covered));

        let ready = service
            .cover
            .as_ref()
            .unwrap()
            .ready(E3)
            .unwrap()
            .expect("ready");
        let commitments: Vec<_> = ready
            .ranges
            .iter()
            .map(|(_, commitment)| *commitment)
            .collect();
        assert_eq!(commitments, round.commitments, "ascending, one per range");
        assert!(ready
            .ranges
            .iter()
            .all(|(hash, commitment)| *hash == keccak256(commitment).0));
        assert_eq!(
            ready.journal_sha256,
            <[u8; 32]>::from(Sha256::digest(journal_sent))
        );

        // A new process over the same database proves nothing again.
        let (prover, chain) = (
            Arc::new(StubProver::default()),
            StubChain::new(HashMap::new(), round.header.root, 20),
        );
        let restarted = cover_service(&db, &spec, &prover, &chain);
        restarted
            .note_input_root(E3, round.header.root, 20)
            .unwrap();
        settle(&restarted).await;
        assert_eq!(prover.calls(), 0);
        assert_eq!(
            restarted
                .cover
                .as_ref()
                .unwrap()
                .ready(E3)
                .unwrap()
                .unwrap(),
            ready
        );
    }

    /// A proof that was running when the process stopped is resumed once, from the durable inputs; a
    /// failed one waits out its backoff and is not hammered.
    #[tokio::test]
    async fn an_interrupted_or_failed_proof_is_retried_once_when_due() {
        let spec = spec(8);
        let round = round(&spec);
        let db = temporary_db();
        let (prover, chain) = (
            Arc::new(StubProver::default()),
            StubChain::new(HashMap::new(), round.header.root, 8),
        );
        let service = cover_service(&db, &spec, &prover, &chain);
        *lock(&chain.vectorx) = seed_round(&service, &round, &[]);
        service.note_input_root(E3, round.header.root, 8).unwrap();

        prover.fail_next.store(1, Ordering::SeqCst);
        settle(&service).await;
        assert_eq!(prover.calls(), 1);
        let CoverState::Proving {
            attempts: 1,
            last_error: Some(error),
            ..
        } = state(&service)
        else {
            panic!("{:?}", state(&service));
        };
        assert!(error.contains("out of memory"));
        // Not due: nothing is run on the passes that follow.
        service
            .cover
            .as_ref()
            .unwrap()
            .job_failed_at
            .lock()
            .unwrap()
            .clear();
        settle(&service).await;
        assert_eq!(prover.calls(), 1);

        // A restart after the backoff resumes it: the record, not the process, holds the job.
        let cover = service.cover.as_ref().unwrap();
        cover
            .update_if(
                E3,
                round.header.root,
                8,
                CoverState::Proving {
                    attempts: 1,
                    last_failure: wall_clock_seconds() - 2 * PROVE_RETRY_BASE_SECONDS,
                    last_error: None,
                },
            )
            .unwrap();
        let (prover2, chain2) = (
            Arc::new(StubProver::default()),
            StubChain::new(lock(&chain.vectorx).clone(), round.header.root, 8),
        );
        let restarted = cover_service(&db, &spec, &prover2, &chain2);
        settle(&restarted).await;
        assert_eq!(prover2.calls(), 1);
        assert!(matches!(state(&restarted), CoverState::Ready(_)));
    }

    /// A cover is never proved for a root that L1 does not hold, and a proof that finishes after the
    /// root changed is dropped.
    #[tokio::test]
    async fn a_stale_root_is_never_proved_or_kept() {
        let spec = spec(8);
        let round = round(&spec);
        let db = temporary_db();
        let (prover, chain) = (
            Arc::new(StubProver::default()),
            StubChain::new(HashMap::new(), [0; 32], 8),
        );
        let service = cover_service(&db, &spec, &prover, &chain);
        *lock(&chain.vectorx) = seed_round(&service, &round, &[]);

        // The program holds another root than the one recorded.
        *lock(&chain.round) = ([9; 32], 8);
        service.note_input_root(E3, round.header.root, 8).unwrap();
        settle(&service).await;
        assert_eq!(prover.calls(), 0);
        let CoverState::Halted { reason, .. } = state(&service) else {
            panic!("{:?}", state(&service));
        };
        assert!(reason.contains("differs from the program's"), "{reason}");

        // The program now holds the recorded root (the halt's retry time has come), and the proof is
        // running when the root changes again.
        *lock(&chain.round) = (round.header.root, 8);
        service
            .cover
            .as_ref()
            .unwrap()
            .update_if(E3, round.header.root, 8, CoverState::Tracking)
            .unwrap();
        let gate = Arc::new(Notify::new());
        *lock(&prover.gate) = Some(Arc::clone(&gate));
        let running = Arc::clone(&service);
        let pass = tokio::spawn(async move { running.cover_pass().await });
        prover.entered.notified().await;
        pass.await.unwrap();
        service.note_input_root(E3, [3; 32], 8).unwrap();
        gate.notify_one();
        let cover = service.cover.as_ref().unwrap();
        while cover.is_running(E3) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let record = cover.record(E3).unwrap().unwrap();
        assert_eq!(record.root, [3; 32]);
        assert_eq!(record.state, CoverState::Tracking);
        assert!(cover.ready(E3).unwrap().is_none());
    }

    /// A leaf that was posted but never proven means no cover, and with no cover the output is held,
    /// never published; once the proof lands the cover is built and the output is staged with
    /// `A || B`. The held output survives a restart in between.
    #[tokio::test]
    async fn a_withheld_leaf_blocks_the_cover_and_so_the_publication() {
        let spec = spec(12);
        let round = round(&spec);
        let db = temporary_db();
        let (prover, chain) = (
            Arc::new(StubProver::default()),
            StubChain::new(HashMap::new(), round.header.root, 12),
        );
        let service = cover_service(&db, &spec, &prover, &chain);
        *lock(&chain.vectorx) = seed_round(&service, &round, &[5]);
        service.note_input_root(E3, round.header.root, 12).unwrap();

        settle(&service).await;
        assert_eq!(
            prover.calls(),
            0,
            "no guest input exists without every proof"
        );
        assert_eq!(state(&service), CoverState::Tracking);

        // The compute guest finishes first: its output is kept, not staged.
        let ciphertext = b"aggregate ciphertext".to_vec();
        let proof_a = compute_proof();
        let accepted = service
            .accept_output(
                &E3.to_string(),
                ciphertext.clone(),
                COMMITMENT,
                proof_a.clone(),
            )
            .await
            .unwrap();
        assert!(matches!(accepted, OutputAcceptance::Held));
        assert!(output_job(&service, &ciphertext).is_none());
        assert!(lock(&chain.validated).is_empty());
        let view = service.cover_view(E3).unwrap().unwrap();
        assert_eq!((view.cover, view.output.is_none()), ("tracking", true));

        // A restart loses nothing: the held output is on disk, and still nothing is staged.
        let (prover2, chain2) = (
            Arc::new(StubProver::default()),
            StubChain::new(lock(&chain.vectorx).clone(), round.header.root, 12),
        );
        let restarted = cover_service(&db, &spec, &prover2, &chain2);
        restarted
            .note_input_root(E3, round.header.root, 12)
            .unwrap();
        assert!(restarted
            .cover
            .as_ref()
            .unwrap()
            .pending_output(E3)
            .unwrap()
            .is_some());
        settle(&restarted).await;
        assert_eq!(prover2.calls(), 0);
        assert!(output_job(&restarted, &ciphertext).is_none());

        // The withheld ballot is posted and proven: the cover is built and the output goes out.
        let (proof, _, _) = bridge_proof(&round.leaves[5]);
        seed_post(&restarted, round.leaves[5].ct_hash, 5, Some(proof));
        settle(&restarted).await;
        assert_eq!(prover2.calls(), 1);
        let job = output_job(&restarted, &ciphertext).expect("the output is staged");
        let ready = restarted
            .cover
            .as_ref()
            .unwrap()
            .ready(E3)
            .unwrap()
            .unwrap();
        let expected = with_cover_tail(&proof_a, &ready.seal, &ready.ranges).unwrap();
        assert_eq!(job_proof(&job), expected);
        assert_eq!(
            lock(&chain2.validated).as_slice(),
            std::slice::from_ref(&expected)
        );
        let view = restarted.cover_view(E3).unwrap().unwrap();
        let output = view.output.unwrap();
        assert_eq!(output.proof, alloy::hex::encode_prefixed(&expected));
        assert!(output.staged);
        assert_eq!(
            output.ciphertext_hash,
            alloy::hex::encode_prefixed(keccak256(&ciphertext))
        );
    }

    /// With the cover ready the output is staged at once, and the program's refusal of a compute
    /// proof keeps it from being held.
    #[tokio::test]
    async fn an_output_is_staged_at_once_when_the_cover_is_ready_and_refused_when_invalid() {
        let spec = spec(8);
        let round = round(&spec);
        let db = temporary_db();
        let (prover, chain) = (
            Arc::new(StubProver::default()),
            StubChain::new(HashMap::new(), round.header.root, 8),
        );
        let service = cover_service(&db, &spec, &prover, &chain);
        *lock(&chain.vectorx) = seed_round(&service, &round, &[]);
        service.note_input_root(E3, round.header.root, 8).unwrap();

        // Not ready, and the program refuses the compute proof: an error, and nothing held.
        *lock(&chain.check) = Err(anyhow::anyhow!("InvalidComputeContext"));
        let refused = service
            .accept_output(&E3.to_string(), b"junk".to_vec(), COMMITMENT, vec![1, 2, 3])
            .await;
        assert!(refused.unwrap_err().to_string().contains("not acceptable"));
        assert!(service
            .cover
            .as_ref()
            .unwrap()
            .pending_output(E3)
            .unwrap()
            .is_none());

        settle(&service).await;
        assert!(matches!(state(&service), CoverState::Ready(_)));
        *lock(&chain.check) = Ok(ProofCheck::CoverRequired);
        let ciphertext = b"aggregate".to_vec();
        let accepted = service
            .accept_output(
                &E3.to_string(),
                ciphertext.clone(),
                COMMITMENT,
                compute_proof(),
            )
            .await
            .unwrap();
        assert!(matches!(accepted, OutputAcceptance::Staged(_)));
        assert!(output_job(&service, &ciphertext).is_some());
    }

    /// A round without inputs needs no cover: the compute proof is staged as it is.
    #[tokio::test]
    async fn a_round_without_inputs_has_no_cover() {
        let spec = spec(8);
        let db = temporary_db();
        let (prover, chain) = (
            Arc::new(StubProver::default()),
            StubChain::new(HashMap::new(), [4; 32], 0),
        );
        let service = cover_service(&db, &spec, &prover, &chain);
        service.note_input_root(E3, [4; 32], 0).unwrap();
        *lock(&chain.check) = Ok(ProofCheck::Accepted);
        let ciphertext = b"aggregate".to_vec();
        let proof_a = compute_proof();

        let accepted = service
            .accept_output(
                &E3.to_string(),
                ciphertext.clone(),
                COMMITMENT,
                proof_a.clone(),
            )
            .await
            .unwrap();

        assert!(matches!(accepted, OutputAcceptance::Staged(_)));
        assert_eq!(
            job_proof(&output_job(&service, &ciphertext).unwrap()),
            proof_a
        );
        assert_eq!(prover.calls(), 0);
    }

    /// The program takes at most 1,024 ranges: a cover of 1,025 is refused before anything is proved,
    /// and one of exactly 1,024 is not.
    #[tokio::test]
    async fn a_cover_over_the_range_cap_is_refused_and_one_at_the_cap_is_proved() {
        for (n, proved) in [
            (MAX_COVER_RANGES as u64 + 1, false),
            (MAX_COVER_RANGES as u64, true),
        ] {
            let spec = Spec {
                leaves_per_block: 1,
                blocks_per_range: 1,
                // The bridge's trees are 11 deep; a shallow one keeps the fixture quick.
                data_root_depth: 1,
                ..spec(n)
            };
            let round = round(&spec);
            assert_eq!(round.commitments.len() as u64, n, "one range per leaf");
            let db = temporary_db();
            let (prover, chain) = (
                Arc::new(StubProver::default()),
                StubChain::new(HashMap::new(), round.header.root, n),
            );
            let service = cover_service(&db, &spec, &prover, &chain);
            *lock(&chain.vectorx) = seed_round(&service, &round, &[]);
            service.note_input_root(E3, round.header.root, n).unwrap();

            settle(&service).await;

            assert_eq!(prover.calls(), usize::from(proved), "n = {n}");
            match state(&service) {
                CoverState::Ready(ready) => assert_eq!(ready.ranges.len() as u64, n),
                CoverState::Halted { reason, .. } => {
                    assert!(!proved);
                    assert!(
                        reason.contains("1025") && reason.contains("at most 1024"),
                        "{reason}"
                    );
                }
                other => panic!("{other:?}"),
            }
        }
    }

    /// A VectorX that does not hold the commitment a proof leads to is not covered either.
    #[tokio::test]
    async fn ranges_that_vectorx_does_not_hold_halt_the_cover() {
        let spec = spec(8);
        let round = round(&spec);
        let db = temporary_db();
        let (prover, chain) = (
            Arc::new(StubProver::default()),
            StubChain::new(HashMap::new(), round.header.root, 8),
        );
        let service = cover_service(&db, &spec, &prover, &chain);
        let mut vectorx = seed_round(&service, &round, &[]);
        let some = *vectorx.keys().next().unwrap();
        vectorx.insert(some, [0x42; 32]);
        *lock(&chain.vectorx) = vectorx;
        service.note_input_root(E3, round.header.root, 8).unwrap();

        settle(&service).await;

        assert_eq!(prover.calls(), 0);
        assert!(matches!(state(&service), CoverState::Halted { .. }));
    }

    /// Leaves that are not a tree of the L1 root are never proved (the guest would refuse them too).
    #[tokio::test]
    async fn inputs_that_are_not_the_l1_tree_are_never_proved() {
        let spec = spec(8);
        let round = round(&spec);
        let db = temporary_db();
        let (prover, chain) = (
            Arc::new(StubProver::default()),
            StubChain::new(HashMap::new(), [0x77; 32], 8),
        );
        let service = cover_service(&db, &spec, &prover, &chain);
        *lock(&chain.vectorx) = seed_round(&service, &round, &[]);
        service.note_input_root(E3, [0x77; 32], 8).unwrap();

        settle(&service).await;

        assert_eq!(prover.calls(), 0);
        let CoverState::Halted { reason, .. } = state(&service) else {
            panic!("{:?}", state(&service));
        };
        assert!(reason.contains("not a cover of the L1 root"), "{reason}");
    }

    #[tokio::test]
    async fn a_corrupted_ready_record_is_proved_again() {
        let spec = spec(8);
        let round = round(&spec);
        let db = temporary_db();
        let (prover, chain) = (
            Arc::new(StubProver::default()),
            StubChain::new(HashMap::new(), round.header.root, 8),
        );
        let service = cover_service(&db, &spec, &prover, &chain);
        *lock(&chain.vectorx) = seed_round(&service, &round, &[]);
        service.note_input_root(E3, round.header.root, 8).unwrap();
        settle(&service).await;
        let cover = service.cover.as_ref().unwrap();
        let mut ready = cover.ready(E3).unwrap().unwrap();
        ready.seal[0] ^= 1;
        // Written as damaged storage would hold it: `update_if` never replaces an intact cover.
        cover
            .save(
                E3,
                &CoverRecord {
                    schema_version: COVER_SCHEMA_VERSION,
                    root: round.header.root,
                    n: 8,
                    state: CoverState::Ready(ready),
                    updated_at: 0,
                },
            )
            .unwrap();
        assert!(cover.ready(E3).unwrap().is_none());

        // The pass moves the record back to tracking and the cover is proved again.
        settle(&service).await;
        settle(&service).await;
        assert_eq!(prover.calls(), 2);
        assert!(cover.ready(E3).unwrap().is_some());
    }

    /// When the cover is ready the output is held before it is staged: a failure to stage it (the
    /// node is down) leaves it kept and answered as held, and the pass stages it later.
    #[tokio::test]
    async fn an_output_that_cannot_be_staged_yet_stays_held() {
        let spec = spec(8);
        let round = round(&spec);
        let db = temporary_db();
        let (prover, chain) = (
            Arc::new(StubProver::default()),
            StubChain::new(HashMap::new(), round.header.root, 8),
        );
        let service = cover_service(&db, &spec, &prover, &chain);
        *lock(&chain.vectorx) = seed_round(&service, &round, &[]);
        service.note_input_root(E3, round.header.root, 8).unwrap();
        settle(&service).await;
        assert!(matches!(state(&service), CoverState::Ready(_)));

        chain.fail_validate.store(true, Ordering::SeqCst);
        let ciphertext = b"aggregate".to_vec();
        let accepted = service
            .accept_output(
                &E3.to_string(),
                ciphertext.clone(),
                COMMITMENT,
                compute_proof(),
            )
            .await
            .unwrap();
        assert!(matches!(accepted, OutputAcceptance::Held));
        assert!(service
            .cover
            .as_ref()
            .unwrap()
            .pending_output(E3)
            .unwrap()
            .is_some_and(|output| !output.staged));
        assert!(output_job(&service, &ciphertext).is_none());

        // The passes that follow do not hammer the node: the failure is backed off.
        assert_eq!(chain.validate_attempts.load(Ordering::SeqCst), 1);
        settle(&service).await;
        settle(&service).await;
        assert_eq!(chain.validate_attempts.load(Ordering::SeqCst), 1);

        chain.fail_validate.store(false, Ordering::SeqCst);
        lock(&service.cover.as_ref().unwrap().stage_failed_at).clear();
        settle(&service).await;
        assert!(output_job(&service, &ciphertext).is_some());
        // A repeated callback is the same statement: it answers with the job.
        let again = service
            .accept_output(&E3.to_string(), ciphertext, COMMITMENT, compute_proof())
            .await
            .unwrap();
        assert!(matches!(again, OutputAcceptance::Staged(_)));
    }

    /// An output held for a root that L1 no longer holds is dropped with the cover.
    #[tokio::test]
    async fn a_changed_root_drops_the_held_output() {
        let spec = spec(8);
        let db = temporary_db();
        let (prover, chain) = (
            Arc::new(StubProver::default()),
            StubChain::new(HashMap::new(), [1; 32], 8),
        );
        let service = cover_service(&db, &spec, &prover, &chain);
        service.note_input_root(E3, [1; 32], 8).unwrap();
        service
            .accept_output(
                &E3.to_string(),
                b"old".to_vec(),
                COMMITMENT,
                compute_proof(),
            )
            .await
            .unwrap();
        let cover = service.cover.as_ref().unwrap();
        assert!(cover.pending_output(E3).unwrap().is_some());

        service.note_input_root(E3, [2; 32], 8).unwrap();

        assert!(cover.pending_output(E3).unwrap().is_none());
    }

    /// Only the EVM's own revert says that a contract lacks a function; a rate limit or a missing
    /// header does not.
    #[test]
    fn only_an_execution_revert_means_no_cover() {
        let response = |code: i64, message: &str, data: Option<&str>| {
            alloy::contract::Error::TransportError(alloy::transports::RpcError::ErrorResp(
                serde_json::from_value(serde_json::json!({
                    "code": code, "message": message, "data": data,
                }))
                .unwrap(),
            ))
        };
        assert!(is_execution_revert(&response(
            3,
            "execution reverted",
            None
        )));
        assert!(is_execution_revert(&response(
            3,
            "execution reverted",
            Some("0xd329bdb8")
        )));
        assert!(is_execution_revert(&response(
            -32000,
            "VM Exception: revert",
            None
        )));
        assert!(!is_execution_revert(&response(
            429,
            "rate limit exceeded",
            None
        )));
        assert!(!is_execution_revert(&response(
            -32000,
            "header not found",
            None
        )));
        assert!(!is_execution_revert(&response(
            -32603,
            "internal error",
            None
        )));
        assert!(!is_execution_revert(
            &alloy::contract::Error::UnknownFunction("f".into())
        ));
    }

    /// A worker that a stopped server left running is stopped at the next start, and the
    /// directories of dead ones are removed; a pid that is not the worker is left alone.
    #[cfg(unix)]
    #[test]
    fn a_restart_stops_the_worker_a_previous_process_left() {
        use std::os::unix::process::CommandExt;
        let work = std::env::temp_dir().join(format!("crisp-cover-work-{}", std::process::id()));
        let (running, unrelated, dead) = (work.join("a"), work.join("b"), work.join("c"));
        for dir in [&running, &unrelated, &dead] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .process_group(0)
            .spawn()
            .unwrap();
        std::fs::write(running.join(PID_FILE), format!("{}\nsleep", child.id())).unwrap();
        // This process is alive but is not the recorded worker.
        std::fs::write(
            unrelated.join(PID_FILE),
            format!("{}\n/no/such/worker", std::process::id()),
        )
        .unwrap();
        std::fs::write(dead.join("input.bin"), b"x").unwrap();

        clean_stale_work(&work).unwrap();

        let status = child.wait().unwrap();
        assert!(!status.success(), "the worker was killed: {status}");
        assert_eq!(std::fs::read_dir(&work).unwrap().count(), 0);
        std::fs::remove_dir_all(work).unwrap();
    }

    /// The appended tail is what #51's `AvailCover.tail` decodes: the vectors of the library's own
    /// tests (`journal-vectors.json`, which `AvailCoverHarness` decodes in Hardhat), behind a
    /// compute tuple.
    #[test]
    fn the_proof_tail_matches_the_solidity_vectors() {
        #[derive(Deserialize)]
        struct Range {
            #[serde(rename = "rangeHash")]
            range_hash: String,
            commitment: String,
        }
        #[derive(Deserialize)]
        struct Tail {
            name: String,
            seal: String,
            ranges: Vec<Range>,
            tail: String,
        }
        #[derive(Deserialize)]
        struct Vectors {
            tails: Vec<Tail>,
        }
        let vectors: Vectors = serde_json::from_str(include_str!(
            "../../../../crates/avail-cover/tests/data/journal-vectors.json"
        ))
        .unwrap();
        let word = |hex: &str| -> [u8; 32] { alloy::hex::decode(hex).unwrap().try_into().unwrap() };
        assert!(vectors.tails.len() >= 5);
        for vector in vectors.tails {
            // The head of the Hardhat test: `abi.encode(bytes seal(1856), keccak("p"), keccak("r"))`.
            let head: Vec<u8> = (
                alloy::primitives::Bytes::from(vec![0xaau8; 1856]),
                keccak256("p"),
                keccak256("r"),
            )
                .abi_encode_params();
            let ranges: Vec<_> = vector
                .ranges
                .iter()
                .map(|range| (word(&range.range_hash), word(&range.commitment)))
                .collect();
            let seal = alloy::hex::decode(&vector.seal).unwrap();
            let expected = [head.clone(), alloy::hex::decode(&vector.tail).unwrap()].concat();
            assert_eq!(
                with_cover_tail(&head, &seal, &ranges).unwrap(),
                expected,
                "{}",
                vector.name
            );
        }
    }

    #[test]
    fn a_compute_proof_that_is_not_the_canonical_tuple_gets_no_tail() {
        let canonical = compute_proof();
        let ranges = [([1; 32], [2; 32])];
        assert!(with_cover_tail(&canonical, &[1; 64], &ranges).is_ok());
        // Trailing bytes would put the tail where `AvailCover.tail` does not look.
        let mut trailing = canonical.clone();
        trailing.extend_from_slice(&[0; 32]);
        assert!(with_cover_tail(&trailing, &[1; 64], &ranges).is_err());
        // A non-canonical offset of the seal.
        let mut offset = canonical.clone();
        offset[31] = 0x80;
        assert!(with_cover_tail(&offset, &[1; 64], &ranges).is_err());
        assert!(with_cover_tail(&canonical[..0x7f], &[1; 64], &ranges).is_err());
        // A seal length beyond the proof.
        let mut long = canonical;
        long[0x7f] = 0xff;
        assert!(with_cover_tail(&long, &[1; 64], &ranges).is_err());
    }

    /// The selector the program's `CoverMissing()` reverts with (`cast sig "CoverMissing()"`), and
    /// the revert data of a failed call as the node answers it.
    #[test]
    fn a_missing_cover_is_recognized_from_the_revert_data() {
        assert_eq!(cover_missing_selector(), [0xd3, 0x29, 0xbd, 0xb8]);
        let reverted = |data: &str| {
            eyre::Report::new(alloy::contract::Error::TransportError(
                alloy::transports::RpcError::ErrorResp(
                    serde_json::from_value(serde_json::json!({
                        "code": 3,
                        "message": "execution reverted",
                        "data": data,
                    }))
                    .unwrap(),
                ),
            ))
        };
        assert_eq!(
            revert_selector(&reverted("0xd329bdb8")),
            Some(cover_missing_selector())
        );
        assert_eq!(
            revert_selector(&reverted("0xd329bdb8aabb")),
            Some(cover_missing_selector())
        );
        assert_ne!(
            revert_selector(&reverted("0x12345678")),
            Some(cover_missing_selector())
        );
        assert_eq!(revert_selector(&eyre::eyre!("connection refused")), None);
    }

    #[test]
    fn range_alerts_fire_at_half_eighty_percent_and_the_cap() {
        let alerts = RangeAlerts::new(1024, [50, 80, 100]);
        assert_eq!(alerts.level(511), None);
        assert_eq!(alerts.level(512), Some(RangeAlert::Warning));
        assert_eq!(alerts.level(818), Some(RangeAlert::Warning));
        assert_eq!(alerts.level(819), Some(RangeAlert::Critical));
        assert_eq!(alerts.level(1023), Some(RangeAlert::Critical));
        assert_eq!(alerts.level(1024), Some(RangeAlert::Page));
        assert_eq!(alerts.level(5_000), Some(RangeAlert::Page));
        let tight = RangeAlerts::new(1024, [10, 20, 30]);
        assert_eq!(tight.level(101), None);
        assert_eq!(tight.level(102), Some(RangeAlert::Warning));
        assert_eq!(tight.level(204), Some(RangeAlert::Critical));
        assert_eq!(tight.level(307), Some(RangeAlert::Page));
    }

    #[test]
    fn the_output_is_late_inside_the_proof_lead_plus_the_margin() {
        let (lead, margin) = (10_800, 7_200);
        assert_eq!(cover_timing(7 * 86_400, lead, margin), CoverTiming::Ok);
        assert_eq!(cover_timing(48 * 3_600, lead, margin), CoverTiming::Warning);
        assert_eq!(cover_timing(18_001, lead, margin), CoverTiming::Warning);
        assert_eq!(cover_timing(18_000, lead, margin), CoverTiming::Late);
        assert_eq!(cover_timing(0, lead, margin), CoverTiming::Late);
    }

    /// The start is refused for a cover-enforcing program unless the cover can be served.
    #[test]
    fn a_cover_enforcing_program_is_refused_without_a_matching_worker() {
        let dir = std::env::temp_dir().join(format!("crisp-cover-startup-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bin = dir.join("worker");
        std::fs::write(&bin, b"").unwrap();
        let config = dir.join("prover.json");
        let pin = format!("0x{}", "ab".repeat(32));
        std::fs::write(
            &config,
            serde_json::json!({"app_commit": {"app_exe_commit": pin, "app_vm_commit": "0x00"}})
                .to_string(),
        )
        .unwrap();
        let (bin, config) = (bin.to_str().unwrap(), config.to_str().unwrap());
        let ok = CoverStartup {
            release_at_deadline: false,
            prover_bin: Some(bin),
            prover_bin_cuda: None,
            prover_config: Some(config),
            exe_commit_pin: Some(&pin),
        };
        assert_eq!(
            check_cover_startup(&ok).unwrap(),
            (CoverProverMode::Local, pin.clone())
        );
        // No worker on this host: the cover waits for a seal, and the pin is still needed.
        let submitted = CoverStartup {
            prover_bin: None,
            prover_config: None,
            ..ok_clone(&ok)
        };
        assert_eq!(
            check_cover_startup(&submitted).unwrap(),
            (CoverProverMode::Submitted, pin.clone())
        );
        let unpinned = CoverStartup {
            exe_commit_pin: None,
            ..ok_clone(&submitted)
        };
        assert!(check_cover_startup(&unpinned)
            .unwrap_err()
            .to_string()
            .contains("COVER_EXE_COMMIT"));

        let released = CoverStartup {
            release_at_deadline: true,
            ..ok_clone(&ok)
        };
        assert!(check_cover_startup(&released)
            .unwrap_err()
            .to_string()
            .contains("AVAIL_GATE_RELEASE_AT_DEADLINE"));
        let no_bin = CoverStartup {
            prover_bin: None,
            ..ok_clone(&ok)
        };
        assert!(check_cover_startup(&no_bin)
            .unwrap_err()
            .to_string()
            .contains("COVER_PROVER_BIN"));
        let no_config = CoverStartup {
            prover_config: None,
            ..ok_clone(&ok)
        };
        assert!(check_cover_startup(&no_config)
            .unwrap_err()
            .to_string()
            .contains("COVER_PROVER_CONFIG"));
        let no_pin = CoverStartup {
            exe_commit_pin: None,
            ..ok_clone(&ok)
        };
        assert!(check_cover_startup(&no_pin)
            .unwrap_err()
            .to_string()
            .contains("COVER_EXE_COMMIT"));
        let other = format!("0x{}", "cd".repeat(32));
        let wrong = CoverStartup {
            exe_commit_pin: Some(&other),
            ..ok_clone(&ok)
        };
        assert!(check_cover_startup(&wrong)
            .unwrap_err()
            .to_string()
            .contains("pins"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn ok_clone<'a>(startup: &CoverStartup<'a>) -> CoverStartup<'a> {
        CoverStartup {
            release_at_deadline: startup.release_at_deadline,
            prover_bin: startup.prover_bin,
            prover_bin_cuda: startup.prover_bin_cuda,
            prover_config: startup.prover_config,
            exe_commit_pin: startup.exe_commit_pin,
        }
    }

    const PIN: &str = "0xabababababababababababababababababababababababababababababababab";

    fn proof_a_and_ciphertext() -> (Vec<u8>, Vec<u8>) {
        (compute_proof(), b"aggregate ciphertext".to_vec())
    }

    /// A cover that is proved elsewhere: the input is served, a seal that the receipt verifier
    /// accepts for it becomes the cover, and the output that waited for it is staged with `A || B`.
    #[tokio::test]
    async fn a_submitted_seal_becomes_the_cover_and_stages_the_held_output() {
        let spec = spec(12);
        let round = round(&spec);
        let db = temporary_db();
        let chain = StubChain::new(HashMap::new(), round.header.root, 12);
        let service = submission_service(&db, &spec, &chain);
        *lock(&chain.vectorx) = seed_round(&service, &round, &[]);
        service.note_input_root(E3, round.header.root, 12).unwrap();
        settle(&service).await;
        assert_eq!(state(&service), CoverState::AwaitingSeal);

        // The compute guest's output arrives first and is held.
        let (proof_a, ciphertext) = proof_a_and_ciphertext();
        let held = service
            .accept_output(
                &E3.to_string(),
                ciphertext.clone(),
                COMMITMENT,
                proof_a.clone(),
            )
            .await
            .unwrap();
        assert!(matches!(held, OutputAcceptance::Held));

        // What the prover is given: the input as the worker reads it, and its journal.
        let view = service.cover_input(E3).await.unwrap();
        let covered = cover(
            Host::new(),
            &round.header,
            round.leaves.iter().cloned().map(Ok),
        )
        .unwrap();
        let journal_bytes = journal::<Host>(&round.header, &covered);
        assert_eq!(view.journal, alloy::hex::encode_prefixed(journal_bytes));
        assert_eq!(
            view.journal_sha256,
            alloy::hex::encode_prefixed(Sha256::digest(journal_bytes))
        );
        assert_eq!(view.exe_commit, PIN);
        assert_eq!(
            view.input_root,
            alloy::hex::encode_prefixed(round.header.root)
        );
        assert_eq!((view.num_inputs, view.chain_id), (12, 1));
        let commitments: Vec<String> = view.ranges.iter().map(|r| r.commitment.clone()).collect();
        assert_eq!(
            commitments,
            round
                .commitments
                .iter()
                .map(alloy::hex::encode_prefixed)
                .collect::<Vec<_>>()
        );
        let bytes = service.cover_input_bytes(E3).await.unwrap();
        let mut expected = Vec::new();
        e3_openvm_types::write_items(&mut expected, round.items().iter().map(Vec::as_slice))
            .unwrap();
        assert_eq!(bytes.input(), expected.as_slice());
        assert_eq!(view.input_bytes, expected.len());

        // A seal the verifier accepts for that journal.
        *lock(&chain.expected_digest) = Some(Sha256::digest(journal_bytes).into());
        let seal = vec![0x5e; 1856];
        let accepted = service.submit_cover_seal(E3, &seal).await.unwrap();
        assert!(!accepted.already_ready && accepted.staged);
        let ready = service.cover.as_ref().unwrap().ready(E3).unwrap().unwrap();
        assert_eq!(ready.seal, seal);
        assert_eq!(
            ready.ranges.iter().map(|(_, c)| *c).collect::<Vec<_>>(),
            round.commitments
        );
        let job = output_job(&service, &ciphertext).expect("the held output was staged");
        assert_eq!(
            job_proof(&job),
            with_cover_tail(&proof_a, &seal, &ready.ranges).unwrap()
        );
        // Another seal for the same cover changes nothing.
        let again = service.submit_cover_seal(E3, &[1, 2, 3]).await.unwrap();
        assert!(again.already_ready);
        assert_eq!(chain.seals_checked.load(Ordering::SeqCst), 1);
    }

    /// Anyone can submit, so a seal is kept only for the input as it stands: a seal for another
    /// journal, an empty or oversized one, or one the verifier refuses is not.
    #[tokio::test]
    async fn a_seal_that_is_not_for_the_rounds_input_is_refused() {
        let spec = spec(8);
        let round = round(&spec);
        let db = temporary_db();
        let chain = StubChain::new(HashMap::new(), round.header.root, 8);
        let service = submission_service(&db, &spec, &chain);
        *lock(&chain.vectorx) = seed_round(&service, &round, &[]);
        service.note_input_root(E3, round.header.root, 8).unwrap();
        settle(&service).await;

        let bad = |result: Result<SealAccepted, CoverAccessError>| {
            assert!(
                matches!(result, Err(CoverAccessError::BadSeal(_))),
                "{result:?}"
            );
        };
        bad(service.submit_cover_seal(E3, &[]).await);
        bad(service
            .submit_cover_seal(E3, &vec![1; MAX_SEAL_BYTES + 1])
            .await);
        assert_eq!(chain.seals_checked.load(Ordering::SeqCst), 0);
        // A seal made for another journal.
        *lock(&chain.expected_digest) = Some([9; 32]);
        bad(service.submit_cover_seal(E3, &[7; 64]).await);
        // The verifier refuses.
        *lock(&chain.expected_digest) = None;
        chain.reject_seal.store(true, Ordering::SeqCst);
        bad(service.submit_cover_seal(E3, &[7; 64]).await);
        assert_eq!(state(&service), CoverState::AwaitingSeal);
        assert!(service.cover.as_ref().unwrap().ready(E3).unwrap().is_none());
        // The detail served publicly says nothing of why.
        assert_eq!(service.cover_view(E3).unwrap().unwrap().detail, None);
    }

    /// Not ready while a leaf lacks its proof (the answer names it), and blocked once L1's root is
    /// not the one the input was built for: a seal for the old input is never accepted.
    #[tokio::test]
    async fn the_input_and_the_seal_wait_for_the_proofs_and_follow_the_root() {
        let spec = spec(12);
        let round = round(&spec);
        let db = temporary_db();
        let chain = StubChain::new(HashMap::new(), round.header.root, 12);
        let service = submission_service(&db, &spec, &chain);
        *lock(&chain.vectorx) = seed_round(&service, &round, &[5]);
        // No root yet.
        assert!(matches!(
            service.cover_input(E3).await,
            Err(CoverAccessError::NotReady { .. })
        ));
        service.note_input_root(E3, round.header.root, 12).unwrap();

        let Err(CoverAccessError::NotReady { missing, .. }) = service.cover_input(E3).await else {
            panic!("the input is served with a leaf unproven");
        };
        assert_eq!(missing, vec![5]);
        assert!(matches!(
            service.submit_cover_seal(E3, &[1; 64]).await,
            Err(CoverAccessError::NotReady { .. })
        ));

        // The proof lands; then the root L1 holds is another one than the server recorded.
        let (proof, _, _) = bridge_proof(&round.leaves[5]);
        seed_post(&service, round.leaves[5].ct_hash, 5, Some(proof));
        assert!(service.cover_input(E3).await.is_ok());
        lock(&service.cover.as_ref().unwrap().prepared).clear();
        *lock(&chain.round) = ([9; 32], 12);
        assert!(matches!(
            service.submit_cover_seal(E3, &[1; 64]).await,
            Err(CoverAccessError::Blocked(_))
        ));
        assert!(service.cover.as_ref().unwrap().ready(E3).unwrap().is_none());
    }

    /// A round that needs no cover, one this server proves none for, and seals checked at the limit.
    #[tokio::test]
    async fn there_is_no_input_or_seal_without_a_cover_and_seals_are_limited() {
        let spec = spec(8);
        let db = temporary_db();
        let chain = StubChain::new(HashMap::new(), [4; 32], 0);
        let service = submission_service(&db, &spec, &chain);
        service.note_input_root(E3, [4; 32], 0).unwrap();
        assert!(matches!(
            service.cover_input(E3).await,
            Err(CoverAccessError::Unavailable)
        ));
        assert!(matches!(
            service.submit_cover_seal(E3, &[1; 64]).await,
            Err(CoverAccessError::Unavailable)
        ));
        let plain = Arc::new(posting_service(
            &temporary_db(),
            &[&Arc::new(FakeAvail::default())],
        ));
        assert!(matches!(
            plain.submit_cover_seal(E3, &[1; 64]).await,
            Err(CoverAccessError::Unavailable)
        ));

        let round = round(&spec);
        let db = temporary_db();
        let chain = StubChain::new(HashMap::new(), round.header.root, 8);
        let service = submission_service(&db, &spec, &chain);
        *lock(&chain.vectorx) = seed_round(&service, &round, &[]);
        service.note_input_root(E3, round.header.root, 8).unwrap();
        let cover = service.cover.as_ref().unwrap();
        let _held: Vec<_> = (0..MAX_CONCURRENT_SEALS)
            .map(|_| cover.seal_slots.try_acquire().unwrap())
            .collect();
        assert!(matches!(
            service.submit_cover_seal(E3, &[1; 64]).await,
            Err(CoverAccessError::Busy)
        ));
    }

    /// A seal that the worker of this host made is held to the same rule: the receipt verifier
    /// must accept it before it is stored.
    #[tokio::test]
    async fn a_local_seal_the_receipt_verifier_refuses_is_not_stored() {
        let spec = spec(8);
        let round = round(&spec);
        let db = temporary_db();
        let (prover, chain) = (
            Arc::new(StubProver::default()),
            StubChain::new(HashMap::new(), round.header.root, 8),
        );
        let service = cover_service(&db, &spec, &prover, &chain);
        *lock(&chain.vectorx) = seed_round(&service, &round, &[]);
        service.note_input_root(E3, round.header.root, 8).unwrap();
        chain.reject_seal.store(true, Ordering::SeqCst);

        settle(&service).await;

        assert_eq!(prover.calls(), 1);
        assert_eq!(chain.seals_checked.load(Ordering::SeqCst), 1);
        let CoverState::Proving {
            attempts: 1,
            last_error: Some(reason),
            ..
        } = state(&service)
        else {
            panic!("{:?}", state(&service));
        };
        assert!(reason.contains("receipt verifier refuses"), "{reason}");
        assert!(service.cover.as_ref().unwrap().ready(E3).unwrap().is_none());
        let detail = service.cover_view(E3).unwrap().unwrap().detail.unwrap();
        assert!(
            !detail.contains("verifier") && !detail.contains("reverted"),
            "{detail}"
        );
    }

    #[tokio::test]
    async fn the_end_of_a_round_drops_what_the_cover_kept() {
        let spec = spec(8);
        let round = round(&spec);
        let db = temporary_db();
        let (prover, chain) = (
            Arc::new(StubProver::default()),
            StubChain::new(HashMap::new(), round.header.root, 8),
        );
        let service = cover_service(&db, &spec, &prover, &chain);
        *lock(&chain.vectorx) = seed_round(&service, &round, &[]);
        service.note_input_root(E3, round.header.root, 8).unwrap();
        settle(&service).await;
        assert!(service.cover_view(E3).unwrap().is_some());

        let cover = service.cover.as_ref().unwrap();
        assert!(cover.should_log(E3, "missing", 1, LOG_REPEAT));
        assert!(!cover.should_log(E3, "missing", 1, LOG_REPEAT));

        service.finish_cover_round(E3);

        assert!(lock(&cover.logged).is_empty());

        assert!(service.cover_view(E3).unwrap().is_none());
        assert!(!service.cover_outstanding(E3));
    }

    /// The ingest does not submit a round again while its output is held: the output is what the
    /// computation was for, however long ago it was submitted and whatever the status says.
    #[tokio::test]
    async fn a_held_output_is_known_as_received_so_the_round_is_not_computed_again() {
        let spec = spec(12);
        let round = round(&spec);
        let db = temporary_db();
        let chain = StubChain::new(HashMap::new(), round.header.root, 12);
        let service = submission_service(&db, &spec, &chain);
        *lock(&chain.vectorx) = seed_round(&service, &round, &[]);
        service.note_input_root(E3, round.header.root, 12).unwrap();
        settle(&service).await;
        assert!(!service.compute_output_received(E3));
        let (proof_a, ciphertext) = proof_a_and_ciphertext();
        let held = service
            .accept_output(&E3.to_string(), ciphertext, COMMITMENT, proof_a)
            .await
            .unwrap();
        assert!(matches!(held, OutputAcceptance::Held));
        assert!(service.compute_output_received(E3));
        assert!(!service.compute_output_received(U256::from(99)));
    }

    /// A cover that was verified is final: the worker of this host failing later, or a stale pass,
    /// must not replace a seal that was accepted meanwhile.
    #[tokio::test]
    async fn a_ready_cover_is_never_replaced_by_a_later_attempt_or_pass() {
        let spec = spec(8);
        let round = round(&spec);
        let db = temporary_db();
        let (prover, chain) = (
            Arc::new(StubProver::default()),
            StubChain::new(HashMap::new(), round.header.root, 8),
        );
        let service = cover_service(&db, &spec, &prover, &chain);
        *lock(&chain.vectorx) = seed_round(&service, &round, &[]);
        service.note_input_root(E3, round.header.root, 8).unwrap();
        let gate = Arc::new(Notify::new());
        *lock(&prover.gate) = Some(Arc::clone(&gate));
        prover.fail_next.store(1, Ordering::SeqCst);

        service.cover_pass().await;
        prover.entered.notified().await;
        let seal = vec![0x5e; 300];
        let accepted = service.submit_cover_seal(E3, &seal).await.unwrap();
        assert!(!accepted.already_ready);
        // The attempt in flight fails now.
        gate.notify_one();
        let cover = service.cover.clone().unwrap();
        for _ in 0..3_000 {
            if lock(&cover.running).is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let ready = cover.ready(E3).unwrap().expect("the accepted seal is kept");
        assert_eq!(ready.seal, seal);
        assert!(
            lock(&cover.job_failed_at).get(&E3).is_none(),
            "the worker's late failure is not a failed job (no alert)"
        );
        // Nor does a pass that worked from an older snapshot replace it.
        let record = cover.record(E3).unwrap().unwrap();
        for stale in [CoverState::AwaitingSeal, CoverState::Tracking] {
            assert!(!cover.update_if(E3, record.root, record.n, stale).unwrap());
        }
        // A second seal for a cover that is ready is a no-op, not an error.
        assert!(
            service
                .submit_cover_seal(E3, &[1, 2, 3])
                .await
                .unwrap()
                .already_ready
        );
        assert_eq!(cover.ready(E3).unwrap().unwrap().seal, seal);
    }

    /// Waiting for a seal does not hide a round that cannot be covered: it halts and alerts as it
    /// does when this host proves.
    #[tokio::test]
    async fn a_round_that_cannot_be_covered_halts_instead_of_waiting_for_a_seal() {
        let spec = spec(8);
        let round = round(&spec);
        let db = temporary_db();
        let chain = StubChain::new(HashMap::new(), round.header.root, 8);
        let service = submission_service(&db, &spec, &chain);
        let mut vectorx = seed_round(&service, &round, &[]);
        let some = *vectorx.keys().next().unwrap();
        vectorx.insert(some, [0x42; 32]);
        *lock(&chain.vectorx) = vectorx;
        service.note_input_root(E3, round.header.root, 8).unwrap();

        settle(&service).await;

        assert!(matches!(state(&service), CoverState::Halted { .. }));
        // The posts of the offending range are asked of the bridge again, so what the input is
        // missing now is their proofs.
        assert!(matches!(
            service.cover_input(E3).await,
            Err(CoverAccessError::NotReady { .. })
        ));

        // And a round that waits is looked at again: it halts when L1's root moved under it.
        let db = temporary_db();
        let chain = StubChain::new(HashMap::new(), round.header.root, 8);
        let service = submission_service(&db, &spec, &chain);
        *lock(&chain.vectorx) = seed_round(&service, &round, &[]);
        service.note_input_root(E3, round.header.root, 8).unwrap();
        settle(&service).await;
        assert_eq!(state(&service), CoverState::AwaitingSeal);
        *lock(&chain.round) = ([0xee; 32], 8);
        lock(&service.cover.as_ref().unwrap().logged).clear();
        lock(&service.cover.as_ref().unwrap().prepared).clear();
        settle(&service).await;
        assert!(matches!(state(&service), CoverState::Halted { .. }));
    }

    /// A round that waits for a seal is proved by the worker of this host once one is configured.
    #[tokio::test]
    async fn a_worker_configured_later_proves_the_round_that_waited_for_a_seal() {
        let spec = spec(8);
        let round = round(&spec);
        let db = temporary_db();
        let chain = StubChain::new(HashMap::new(), round.header.root, 8);
        let waiting = submission_service(&db, &spec, &chain);
        *lock(&chain.vectorx) = seed_round(&waiting, &round, &[]);
        waiting.note_input_root(E3, round.header.root, 8).unwrap();
        settle(&waiting).await;
        assert_eq!(state(&waiting), CoverState::AwaitingSeal);
        drop(waiting);

        let prover = Arc::new(StubProver::default());
        let service = cover_service(&db, &spec, &prover, &chain);
        settle(&service).await;
        assert_eq!(prover.calls(), 1);
        assert!(matches!(state(&service), CoverState::Ready(_)));
    }

    /// The proof took hours: a node that cannot be asked about the seal is asked again, and the
    /// round is not proved again.
    #[tokio::test]
    async fn a_local_seal_is_kept_while_the_node_cannot_check_it() {
        let spec = spec(8);
        let round = round(&spec);
        let db = temporary_db();
        let (prover, chain) = (
            Arc::new(StubProver::default()),
            StubChain::new(HashMap::new(), round.header.root, 8),
        );
        let service = cover_service(&db, &spec, &prover, &chain);
        *lock(&chain.vectorx) = seed_round(&service, &round, &[]);
        service.note_input_root(E3, round.header.root, 8).unwrap();
        chain.seal_errors.store(3, Ordering::SeqCst);

        settle(&service).await;

        assert_eq!(prover.calls(), 1, "the seal is not proved again");
        assert!(matches!(state(&service), CoverState::Ready(_)));
        assert_eq!(chain.seals_checked.load(Ordering::SeqCst), 1);
    }

    /// The bridge's answer is stored as the post's proof only if VectorX holds the commitment its
    /// path leads to for the range it names; otherwise the post stays unproven and the bridge is
    /// asked again, so one wrong answer cannot halt the round's cover for good.
    #[tokio::test]
    async fn a_bridge_proof_vectorx_does_not_back_is_not_stored_and_is_asked_again() {
        use super::super::remote_posting::cover_inputs_tests::valid_abi_proof;
        let spec = spec(2);
        let db = temporary_db();
        let chain = StubChain::new(HashMap::new(), [0; 32], 0);
        let avail = Arc::new(FakeAvail::default());
        let service = service_with_avail(&db, &spec, None, &chain, &avail);
        let ct_hash = [0x11; 32];
        seed_post(&service, ct_hash, 1, None);
        *lock(&avail.proofs_ready) = true;
        let proven = || matches!(standing(&service, ct_hash).0, Standing::Proven);
        let proof = valid_abi_proof(ct_hash, keccak256(ct_hash).0);
        let (range_hash, commitment) =
            super::super::remote_posting::check_bridge_proof(&proof, &ct_hash).unwrap();

        // VectorX holds nothing for the range yet, then another commitment: not stored.
        for held in [None, Some([0x42; 32])] {
            if let Some(held) = held {
                lock(&chain.vectorx).insert(range_hash, held);
            }
            forget_polls(&service);
            assert_eq!(service.poll_proofs().await.unwrap(), 0);
            assert!(!proven());
            assert!(standing(&service, ct_hash).1, "still awaiting a proof");
        }
        // The commitment it leads to: stored.
        lock(&chain.vectorx).insert(range_hash, commitment);
        forget_polls(&service);
        assert_eq!(service.poll_proofs().await.unwrap(), 1);
        assert!(proven());
    }

    /// When the ranges of a cover cannot be resolved against VectorX, the posts under the offending
    /// range are taken back to awaiting a proof, so the bridge is asked again; the others stay.
    #[tokio::test]
    async fn the_posts_of_a_range_vectorx_does_not_back_are_asked_of_the_bridge_again() {
        let spec = spec(20);
        let round = round(&spec);
        let db = temporary_db();
        let (prover, chain) = (
            Arc::new(StubProver::default()),
            StubChain::new(HashMap::new(), round.header.root, 20),
        );
        let service = cover_service(&db, &spec, &prover, &chain);
        let mut vectorx = seed_round(&service, &round, &[]);
        let offending = *vectorx.keys().next().unwrap();
        vectorx.insert(offending, [0x42; 32]);
        *lock(&chain.vectorx) = vectorx;
        service.note_input_root(E3, round.header.root, 20).unwrap();

        settle(&service).await;

        assert!(matches!(state(&service), CoverState::Halted { .. }));
        let posting = service.remote_posting().unwrap();
        let AvailabilityInputs::NotReady { missing } = posting.availability_inputs(E3, 20).unwrap()
        else {
            panic!("the proofs under the offending range are still stored");
        };
        assert!(!missing.is_empty() && missing.len() < 20, "{missing:?}");
        for index in missing {
            let hash = round.leaves[index as usize].ct_hash;
            let (state, awaiting) = standing(&service, hash);
            assert!(matches!(state, Standing::Posted) && awaiting);
        }
    }

    // -- the real receipt verifier ---------------------------------------------------------------

    /// The chain of `real_receipt_verifier_accepts_and_refuses_seals_over_http`: every read of the
    /// seal path is the real `L1Chain` against a node that holds the real OpenVM receipt verifier.
    /// Only the compute proof's own checks (guest A, the Interfold lifecycle) are not deployed, so
    /// they accept and record what would be sent.
    struct RealChain {
        l1: L1Chain,
        validated: Mutex<Vec<Vec<u8>>>,
    }

    #[async_trait]
    impl CoverChain for RealChain {
        async fn range_commitment(&self, range_hash: [u8; 32]) -> anyhow::Result<[u8; 32]> {
            self.l1.range_commitment(range_hash).await
        }

        async fn round(&self, e3_id: U256) -> anyhow::Result<([u8; 32], u64)> {
            self.l1.round(e3_id).await
        }

        async fn check_compute_proof(
            &self,
            _: U256,
            _: B256,
            _: B256,
            _: Vec<u8>,
        ) -> anyhow::Result<ProofCheck> {
            Ok(ProofCheck::CoverRequired)
        }

        async fn verify_seal(
            &self,
            seal: &[u8],
            journal_digest: [u8; 32],
        ) -> anyhow::Result<SealCheck> {
            self.l1.verify_seal(seal, journal_digest).await
        }

        async fn validate_output(
            &self,
            _: U256,
            _: B256,
            _: B256,
            proof: Vec<u8>,
        ) -> anyhow::Result<()> {
            lock(&self.validated).push(proof);
            Ok(())
        }
    }

    fn real_env(name: &str) -> String {
        std::env::var(name)
            .unwrap_or_else(|_| panic!("{name} is not set; see scripts/cover-real-crypto.sh"))
    }

    fn cast_send(rpc: &str, args: &[&str]) {
        let cast = std::env::var("CAST").unwrap_or_else(|_| "cast".into());
        let status = std::process::Command::new(cast)
            .args([
                "send",
                "--rpc-url",
                rpc,
                "--private-key",
                &real_env("REAL_SENDER_KEY"),
            ])
            .args(args)
            .stdout(std::process::Stdio::null())
            .status()
            .expect("cast runs");
        assert!(status.success(), "cast send {args:?}");
    }

    /// The seal path against real crypto: the OpenVM receipt verifier (the Halo2 verifier and the
    /// guest's image id) on a node, the real worker proving the real guest through
    /// `scripts/prove-cover.sh`, and the real HTTP routes. Run by `scripts/cover-real-crypto.sh`,
    /// which needs the worker, the OpenVM setup and `anvil`; the round is synthetic (valid Avail
    /// proofs made by `avail-cover`), its L1 state is set on a fixture program.
    #[ignore = "needs a node with the receipt verifier and the OpenVM worker: scripts/cover-real-crypto.sh"]
    #[actix_web::test]
    async fn real_receipt_verifier_accepts_and_refuses_seals_over_http() {
        let rpc = real_env("REAL_RPC_URL");
        let program: Address = real_env("REAL_PROGRAM").parse().unwrap();
        let vectorx: Address = real_env("REAL_VECTORX").parse().unwrap();
        let mut spec = spec(3);
        spec.program = program.into();
        spec.leaves_per_block = 1;
        spec.blocks_per_range = 2;
        let round = round(&spec);
        let db = temporary_db();
        let chain = Arc::new(RealChain {
            l1: L1Chain {
                receipt_verifier: real_env("REAL_VERIFIER").parse().unwrap(),
                image_id: real_env("REAL_IMAGE_ID").parse().unwrap(),
                http_rpc_url: rpc.clone(),
                private_key: real_env("REAL_SENDER_KEY"),
                program,
                vectorx,
            },
            validated: Mutex::default(),
        });
        let mut service = posting_service(&db, &[&Arc::new(FakeAvail::default())]);
        service.cover = Some(Arc::new(
            CoverPipeline::new(
                &db,
                CoverSettings {
                    chain_id: spec.chain_id,
                    program: spec.program,
                    prover: None,
                    chain: Arc::clone(&chain) as Arc<dyn CoverChain>,
                    exe_commit: real_env("REAL_EXE_COMMIT"),
                    alerts: RangeAlerts::new(MAX_COVER_RANGES, [50, 80, 100]),
                    consolidate: false,
                    proof_lead_seconds: 10_800,
                    margin_seconds: 7_200,
                },
            )
            .unwrap(),
        ));
        let service = Arc::new(service);

        // L1 as it stands for this round: VectorX's commitments and the program's root.
        let commitments = seed_round(&service, &round, &[]);
        for (range_hash, commitment) in &commitments {
            cast_send(
                &rpc,
                &[
                    &vectorx.to_string(),
                    "setCommitment(bytes32,bytes32)",
                    &alloy::hex::encode_prefixed(range_hash),
                    &alloy::hex::encode_prefixed(commitment),
                ],
            );
        }
        cast_send(
            &rpc,
            &[
                &program.to_string(),
                "setRound(uint256,uint256,uint256)",
                &E3.to_string(),
                &U256::from_be_bytes(round.header.root).to_string(),
                "3",
            ],
        );
        service.note_input_root(E3, round.header.root, 3).unwrap();
        settle(&service).await;
        assert_eq!(state(&service), CoverState::AwaitingSeal);
        let (proof_a, ciphertext) = proof_a_and_ciphertext();
        let held = service
            .accept_output(
                &E3.to_string(),
                ciphertext.clone(),
                COMMITMENT,
                proof_a.clone(),
            )
            .await
            .unwrap();
        assert!(matches!(held, OutputAcceptance::Held));

        // The real routes on a real socket.
        let data = actix_web::web::Data::from(Arc::clone(&service));
        let limiter = actix_web::web::Data::new(
            crate::server::rate_limit::ChainRateLimiter::with_trust(false),
        );
        let server = actix_web::HttpServer::new(move || {
            actix_web::App::new()
                .app_data(data.clone())
                .app_data(limiter.clone())
                .configure(crate::server::routes::setup_routes)
        })
        .workers(2)
        .bind(("127.0.0.1", 0))
        .unwrap();
        let url = format!("http://{}", server.addrs()[0]);
        actix_web::rt::spawn(server.run());
        eprintln!("REAL: the server's routes are on {url}; round {E3}, program {program}");

        // 1. The operator's script: fetch, check the pins, prove with the worker, POST the seal.
        let (script, base) = (real_env("REAL_PROVE_SCRIPT"), url.clone());
        let output = tokio::task::spawn_blocking(move || {
            std::process::Command::new(script)
                .args([base, E3.to_string()])
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        eprintln!(
            "REAL: prove-cover.sh exit {:?}\n{}{}",
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.status.success());
        assert!(matches!(state(&service), CoverState::Ready(_)));
        let cover = service.cover.clone().unwrap();
        let ready = cover.ready(E3).unwrap().unwrap();
        let job = output_job(&service, &ciphertext).expect("the held output was staged");
        let staged = job_proof(&job);
        let expected = with_cover_tail(&proof_a, &ready.seal, &ready.ranges).unwrap();
        assert_eq!(staged, expected, "A || tail, byte for byte");
        assert_eq!(lock(&chain.validated).last(), Some(&expected));
        assert_eq!(&staged[..proof_a.len()], proof_a.as_slice());
        eprintln!(
            "REAL: (1) cover Ready; output staged; proof = A ({} bytes) || tail ({} bytes), keccak {}; seal {} bytes",
            proof_a.len(),
            staged.len() - proof_a.len(),
            keccak256(&staged),
            ready.seal.len()
        );

        // The same cover, back to waiting, for the refusals below.
        let client = reqwest::Client::new();
        let post = |body: Vec<u8>| {
            let (client, url) = (
                client.clone(),
                format!("{url}/availability/cover-seal/{E3}"),
            );
            async move {
                let response = client.post(url).body(body).send().await.unwrap();
                (response.status().as_u16(), response.text().await.unwrap())
            }
        };
        let record = cover.record(E3).unwrap().unwrap();
        // `update_if` never replaces a ready cover, so the record is rewritten directly.
        cover
            .save(
                E3,
                &CoverRecord {
                    state: CoverState::AwaitingSeal,
                    ..record
                },
            )
            .unwrap();

        // 2. One flipped byte anywhere in the seal is refused by the verifier: 422, not 503.
        for position in [4, 100, 900, ready.seal.len() - 1] {
            let mut tampered = ready.seal.clone();
            tampered[position] ^= 1;
            let (status, body) = post(tampered).await;
            eprintln!("REAL: (2) seal byte {position} flipped -> {status} {body}");
            assert_eq!(status, 422, "{body}");
            assert_eq!(state(&service), CoverState::AwaitingSeal);
        }
        let (status, body) = post(ready.seal[..ready.seal.len() - 32].to_vec()).await;
        eprintln!("REAL: (2) seal cut short -> {status} {body}");
        assert_eq!(status, 422);

        // 3. The node goes away: the valid seal gets 503 (the verifier was not reached), and the
        // cover stays unready rather than refused.
        let pid = real_env("REAL_ANVIL_PID");
        assert!(std::process::Command::new("kill")
            .arg(&pid)
            .status()
            .unwrap()
            .success());
        tokio::time::sleep(Duration::from_secs(2)).await;
        let (status, body) = post(ready.seal.clone()).await;
        eprintln!("REAL: (3) node down, the valid seal -> {status} {body}");
        assert_eq!(status, 503, "{body}");
        assert_eq!(state(&service), CoverState::AwaitingSeal);
    }
}
