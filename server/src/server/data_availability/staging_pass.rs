// SPDX-License-Identifier: LGPL-3.0-only

//! The staging pass: what `POST /voting/remote-input` requires before it stores bytes and signs.
//!
//! The server attests availability of a ciphertext before the `cast` on the remote chain, so
//! anyone could fill its storage with bytes that are never cast. Requiring the slot's signature
//! would let the server tell a vote from a mask, which the ballot design keeps indistinguishable.
//! A pass (`extensions/core/circuits/staging_pass`) proves only that the sender holds the key of
//! SOME slot registered in the round's census, bound to this request and to a one-time tag, and
//! reveals neither the slot nor the key. The server keeps each tag of a round and refuses a repeat,
//! so a slot key stages at most `STAGING_MAX_REQUESTS_PER_SLOT` ciphertexts a round.
//!
//! The checks run cheapest first and the proof verification last. This is anti-spam, not
//! soundness: the remote contract checks the ballot and the census root itself.
//!
//! What a pass reveals is the census root it was proved against, and with it how large the
//! sender's census was. To keep that from telling senders apart, the round's newest root is
//! accepted, and an older one only for `STAGING_ROOT_GRACE_SECONDS` after a newer one was first
//! seen (`RootSet`). The verification itself is rationed per round and overall before it starts
//! (`VerifyBudget`), because a junk proof of the right length costs a `bb` run all the same.
//!
//! The proof is verified by the Barretenberg CLI (`bb verify`), the pinned 6.0.0 that made the
//! verification key. No workspace crate verifies an UltraHonk proof natively, and a verifier of
//! our own would be a second implementation of the protocol to keep in step with `bb`. A
//! subprocess costs tens of milliseconds, so the number of concurrent verifications and the time
//! one may take are bounded.

use super::*;
use crate::{
    config::{self, ProgramKind},
    server::indexer,
};
use crisp_remote_input::{
    staging_request_digest, wallet_staging_request_digest, RemoteInputSource, StagingPassStatement,
};
use std::{
    collections::VecDeque,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tokio::process::Command;

/// The Barretenberg version the verification key belongs to. A proof made with the key of another
/// version cannot verify, so the server refuses to start with a different `bb`.
const BB_VERSION: &str = "6.0.0";
/// One verification takes tens of milliseconds; a hung `bb` must not hold a slot forever.
const VERIFY_TIMEOUT: Duration = Duration::from_secs(30);
/// `bb` is multi-threaded and the endpoint is public: a few at a time are enough.
const MAX_CONCURRENT_VERIFICATIONS: usize = 2;
/// How long a request may wait for a verification slot before it is turned away (503). Forcing a
/// verification needs only public data, so the queue must not grow with the flood.
const VERIFY_QUEUE_TIMEOUT: Duration = Duration::from_secs(2);
/// The bytes of a proof of each pass circuit: fixed by its size (zero knowledge, `evm`). Anything
/// else cannot verify, so it is refused before `bb` is spawned.
/// `staging_pass`, 2^17 gates.
const PROOF_BYTES: usize = 9152;
/// `staging_pass_votes`, 2^15 gates.
const VOTES_PROOF_BYTES: usize = 8384;
/// The most often the remote chain is asked for census roots of one round on behalf of requests
/// that name a root not known yet.
const ROOT_REFRESH_INTERVAL: Duration = Duration::from_secs(5);

/// Why a staging pass was refused. The message reaches the caller.
const MALFORMED: &str = "The staging pass is malformed";
const NOT_FOR_REQUEST: &str = "The staging pass was not made for this request";
const WRONG_LIMIT: &str = "The staging pass was made for another request limit";
const UNKNOWN_ROOT: &str = "The staging pass names a census root this round has not had";
const STALE_ROOT: &str =
    "The staging pass names a census root this round has superseded; prove against the newest census";
const ROUND_BUSY: &str = "This round is receiving too many staging passes, try again shortly";
const SERVER_BUSY: &str = "The server is checking too many staging passes, try again shortly";
const TOO_MANY_BAD_PASSES: &str =
    "Too many staging passes from this address were refused, try again later";

/// Proofs from one address that fail verification, within `VERIFY_WINDOW`, before its passes are
/// refused unchecked. An honest client fails with a bad proof about never; a flood of junk is what
/// this bounds, per sender instead of per round, so junk from a few addresses cannot spend a round's
/// verification budget and turn voters away.
const BAD_PROOFS_PER_ADDRESS: usize = 3;
/// Addresses whose failures are remembered before those that went quiet are dropped.
const BAD_PROOF_ADDRESSES_BEFORE_SWEEP: usize = 4_096;

/// The verifications that failed, by sender.
#[derive(Default)]
struct BadProofs {
    by_caller: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl BadProofs {
    /// Whether `caller` may have a pass verified now.
    fn allows(&self, caller: &str, now: Instant) -> bool {
        let mut by_caller = lock(&self.by_caller);
        let Some(failures) = by_caller.get_mut(caller) else {
            return true;
        };
        prune(failures, now);
        failures.len() < BAD_PROOFS_PER_ADDRESS
    }

    fn record(&self, caller: &str, now: Instant) {
        let mut by_caller = lock(&self.by_caller);
        if by_caller.len() > BAD_PROOF_ADDRESSES_BEFORE_SWEEP {
            by_caller.retain(|_, failures| {
                prune(failures, now);
                !failures.is_empty()
            });
        }
        by_caller
            .entry(caller.to_owned())
            .or_default()
            .push_back(now);
    }
}
const TAG_USED: &str = "The staging pass was already used";
const BAD_PROOF: &str = "The staging pass proof is invalid";

/// Checks a staging pass proof against the key of the circuit.
#[async_trait::async_trait]
pub(super) trait PassVerifier: Send + Sync {
    /// `Ok(true)` for a valid proof of these public inputs (raw 32-byte fields, concatenated),
    /// `Ok(false)` for one that is not, `Err` when the check could not be run.
    async fn verify(&self, proof: &[u8], public_inputs: &[u8]) -> anyhow::Result<bool>;
}

/// `bb verify` with the verification key of the circuit.
pub(super) struct BbVerifier {
    bb: PathBuf,
    vk: PathBuf,
    crs: Option<PathBuf>,
    slots: Semaphore,
}

impl BbVerifier {
    /// Fail at startup, not on the first pass: the key must be there and `bb` must be the version
    /// that made it.
    pub(super) fn new(bb: &str, vk: &str, crs: Option<&str>) -> anyhow::Result<Self> {
        anyhow::ensure!(
            std::fs::metadata(vk).is_ok_and(|key| key.len() > 0),
            "STAGING_PASS_VK_PATH '{vk}' is not a readable, non-empty verification key"
        );
        let output = std::process::Command::new(bb)
            .arg("--version")
            .output()
            .map_err(|error| anyhow::anyhow!("BB_BINARY_PATH '{bb}' cannot run: {error}"))?;
        let version = String::from_utf8_lossy(&output.stdout);
        anyhow::ensure!(
            version.trim() == BB_VERSION,
            "BB_BINARY_PATH '{bb}' is bb {}, but the staging pass key needs {BB_VERSION}",
            version.trim()
        );
        Ok(Self {
            bb: bb.into(),
            vk: vk.into(),
            crs: crs.map(Into::into),
            slots: Semaphore::new(MAX_CONCURRENT_VERIFICATIONS),
        })
    }

    async fn run(&self, dir: &Path, proof: &[u8], public_inputs: &[u8]) -> anyhow::Result<bool> {
        tokio::fs::create_dir(dir).await?;
        let (proof_path, inputs_path) = (dir.join("proof"), dir.join("public_inputs"));
        tokio::fs::write(&proof_path, proof).await?;
        tokio::fs::write(&inputs_path, public_inputs).await?;
        // The default target, `evm` (keccak transcript, zero knowledge), which the SDK proves with.
        let mut command = Command::new(&self.bb);
        command
            .args(["verify", "-t", "evm", "-p"])
            .arg(&proof_path)
            .arg("-i")
            .arg(&inputs_path)
            .arg("-k")
            .arg(&self.vk)
            .kill_on_drop(true);
        if let Some(crs) = &self.crs {
            command.arg("--crs_path").arg(crs);
        }
        let verification = command.output();
        let output = tokio::time::timeout(VERIFY_TIMEOUT, verification)
            .await
            .map_err(|_| anyhow::anyhow!("bb verify did not finish in {VERIFY_TIMEOUT:?}"))??;
        if !output.status.success() {
            tracing::debug!(
                "bb verify refused a staging pass: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(output.status.success())
    }
}

#[async_trait::async_trait]
impl PassVerifier for BbVerifier {
    async fn verify(&self, proof: &[u8], public_inputs: &[u8]) -> anyhow::Result<bool> {
        let _slot = tokio::time::timeout(VERIFY_QUEUE_TIMEOUT, self.slots.acquire())
            .await
            .map_err(|_| anyhow::anyhow!("the staging pass verifier is busy"))??;
        let dir =
            std::env::temp_dir().join(format!("crisp-staging-pass-{:016x}", rand::random::<u64>()));
        let verified = self.run(&dir, proof, public_inputs).await;
        let _ = tokio::fs::remove_dir_all(&dir).await;
        verified
    }
}

/// One census root a round has had, with what decides whether a pass may still name it.
struct RootEntry {
    root: U256,
    /// When the server first saw a newer root. `None` for the newest root, and for a root that was
    /// already old when the server first read the round: only a root superseded a moment ago may be
    /// named (`StagingLimits::root_grace`).
    superseded_at: Option<Instant>,
    /// The last read of the chain that showed this root. Only an unproven root's matters.
    confirmed_at: Instant,
}

/// The census roots of one round, in the order the census produced them.
///
/// A pass names the root it was proved against, and the root tells the server how large the
/// sender's census was: the sender is one of the members registered when it was current. If every
/// root of the round's history were acceptable, a sender with a stale view, or one that stages
/// right after registering, would stand out from the other senders by the root it names. So only
/// the newest root is accepted outright, and an older one only for a short grace after it was
/// superseded, so a sender that proved against the previous root while another member registered
/// still passes.
#[derive(Default)]
struct RootSet {
    /// Roots of proven blocks. They stay: the node keeps these blocks.
    proven: Vec<RootEntry>,
    proven_roots: HashSet<U256>,
    /// Roots that only blocks the node can still replace show, replaced as a whole by each read of
    /// the chain's tail and promoted to `proven` once a proven read lists them. An unproven root
    /// that no read has confirmed lately lapses (`StagingLimits::unproven_root_ttl`), so a
    /// registration in a dropped block is not a valid root for good.
    unproven: Vec<RootEntry>,
    /// When a complete read of the chain last finished.
    refreshed_at: Option<Instant>,
}

impl RootSet {
    fn live_unproven(&self, now: Instant, ttl: Duration) -> impl Iterator<Item = &RootEntry> {
        self.unproven
            .iter()
            .filter(move |entry| now.saturating_duration_since(entry.confirmed_at) < ttl)
    }

    /// The newest root the server may still believe in.
    fn latest(&self, now: Instant, ttl: Duration) -> Option<U256> {
        self.live_unproven(now, ttl)
            .last()
            .or(self.proven.last())
            .map(|entry| entry.root)
    }

    /// How many registrations the round is known to have had.
    fn census_size(&self) -> usize {
        self.proven.len() + self.unproven.len()
    }

    fn is_fresh(&self, now: Instant, interval: Duration) -> bool {
        self.refreshed_at
            .is_some_and(|at| now.saturating_duration_since(at) < interval)
    }

    fn standing(&self, root: U256, now: Instant, limits: &StagingLimits) -> RootStanding {
        if self.accepts(root, now, limits) {
            RootStanding::Accepted
        } else if self.knows(root) {
            RootStanding::Superseded
        } else {
            RootStanding::Unknown
        }
    }

    /// Whether the round has had `root`, whether or not a pass may still name it.
    fn knows(&self, root: U256) -> bool {
        self.proven_roots.contains(&root) || self.unproven.iter().any(|entry| entry.root == root)
    }

    /// Whether a pass may name `root` now.
    fn accepts(&self, root: U256, now: Instant, limits: &StagingLimits) -> bool {
        if self.latest(now, limits.unproven_root_ttl) == Some(root) {
            return true;
        }
        let recent = |entry: &&RootEntry| {
            entry.root == root
                && entry
                    .superseded_at
                    .is_some_and(|at| now.saturating_duration_since(at) < limits.root_grace)
        };
        self.live_unproven(now, limits.unproven_root_ttl)
            .any(|entry| recent(&entry))
            || self.proven.iter().rev().any(|entry| recent(&entry))
    }

    /// What a read of the chain starts from. A read has two phases (`merge`), so this is taken once
    /// before it, not by each phase: the second phase would otherwise see the first one's roots as
    /// history.
    fn begin_read(&self, now: Instant, ttl: Duration) -> Read {
        Read {
            had_previous: self.refreshed_at.is_some(),
            old_latest: self.latest(now, ttl),
            fresh: HashSet::new(),
        }
    }

    /// Take in one phase of a read of the chain: the roots of newly proven blocks, in order, or the
    /// whole unproven tail after them.
    ///
    /// A root that stops being the newest is superseded now: the server cannot tell when its
    /// successor registered, only that it was not there at the last read. Roots that the read
    /// brings in below the newest are superseded now too, unless the server had never completed a
    /// read of the round, which would otherwise make the whole history acceptable for the grace.
    fn merge(
        &mut self,
        read: &mut Read,
        newly_proven: Vec<U256>,
        tail: Option<Vec<U256>>,
        now: Instant,
    ) {
        for root in newly_proven {
            if !self.proven_roots.insert(root) {
                continue;
            }
            let promoted = self.unproven.iter().find(|entry| entry.root == root);
            if promoted.is_none() {
                read.fresh.insert(root);
            }
            self.proven.push(RootEntry {
                root,
                superseded_at: promoted.and_then(|entry| entry.superseded_at),
                confirmed_at: now,
            });
        }
        let proven_roots = &self.proven_roots;
        self.unproven
            .retain(|entry| !proven_roots.contains(&entry.root));

        if let Some(tail) = tail {
            let before = std::mem::take(&mut self.unproven);
            for root in tail {
                if self.proven_roots.contains(&root)
                    || self.unproven.iter().any(|entry| entry.root == root)
                {
                    continue;
                }
                let previous = before.iter().find(|entry| entry.root == root);
                if previous.is_none() {
                    read.fresh.insert(root);
                }
                self.unproven.push(RootEntry {
                    root,
                    superseded_at: previous.and_then(|entry| entry.superseded_at),
                    confirmed_at: now,
                });
            }
        }

        let newest = self
            .unproven
            .last()
            .or(self.proven.last())
            .map(|entry| entry.root);
        for entry in self.proven.iter_mut().chain(self.unproven.iter_mut()) {
            if Some(entry.root) == newest {
                continue;
            }
            if Some(entry.root) == read.old_latest
                || (read.had_previous && read.fresh.contains(&entry.root))
            {
                entry.superseded_at = Some(now);
            }
        }
    }
}

/// The facts a read of the chain holds across its phases (`RootSet::begin_read`).
struct Read {
    /// A read of this round finished before.
    had_previous: bool,
    /// The newest root before the read.
    old_latest: Option<U256>,
    /// The roots the read has brought in so far.
    fresh: HashSet<U256>,
}

/// What the server makes of the census root a pass names.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum RootStanding {
    /// The newest root, or one superseded within the grace.
    Accepted,
    /// The round had this root but a newer one has replaced it for good: prove again against the
    /// newest census.
    Superseded,
    /// The round has not had it, as far as the chain shows. A member that registered a moment ago
    /// is read at the next refresh, so a client may send the same pass again.
    Unknown,
}

/// The census roots of one round.
#[derive(Default)]
struct RoundRoots {
    /// Behind a plain lock so a request is answered from what is known without waiting for any
    /// read of the chain.
    roots: Mutex<RootSet>,
    refresh: tokio::sync::Mutex<Refresh>,
}

#[derive(Default)]
struct Refresh {
    /// Where the proven blocks have been read to: only ever a position of a proven block, because
    /// the node replaces the blocks of an epoch that is never proven.
    proven_cursor: Option<String>,
    /// When the chain was last asked, whether or not the read succeeded.
    last: Option<Instant>,
}

/// The tunables of the pass checks. `config.rs` documents each one.
#[derive(Clone, Copy, Debug)]
pub(super) struct StagingLimits {
    /// How long a census root stays acceptable after a newer one was seen.
    pub(super) root_grace: Duration,
    /// How long an unproven census root stays acceptable after the last read that showed it.
    pub(super) unproven_root_ttl: Duration,
    /// Passes verified per minute across all rounds.
    pub(super) verify_per_minute: u32,
    /// Passes verified per minute for one round.
    pub(super) verify_per_round_per_minute: u32,
}

impl Default for StagingLimits {
    fn default() -> Self {
        Self {
            root_grace: Duration::from_secs(config::default_staging_root_grace_seconds()),
            unproven_root_ttl: Duration::from_secs(
                config::default_staging_unproven_root_ttl_seconds(),
            ),
            verify_per_minute: config::default_staging_verify_per_minute(),
            verify_per_round_per_minute: config::default_staging_verify_per_round_per_minute(),
        }
    }
}

impl StagingLimits {
    pub(super) fn from_config(config: &Config) -> Self {
        Self {
            root_grace: Duration::from_secs(config.staging_root_grace_seconds),
            unproven_root_ttl: Duration::from_secs(config.staging_unproven_root_ttl_seconds),
            verify_per_minute: config.staging_verify_per_minute,
            verify_per_round_per_minute: config.staging_verify_per_round_per_minute,
        }
    }
}

/// The window the verification limits count over.
const VERIFY_WINDOW: Duration = Duration::from_secs(60);
/// Rounds the verification budget tracks before it drops those that went quiet.
const VERIFY_ROUNDS_BEFORE_SWEEP: usize = 1_024;

/// The verifications the server has started lately, overall and by round. A pass that reaches
/// `bb verify` costs a processor and needs only public data to forge, so the budget is spent
/// before the proof is checked, whatever the proof turns out to be.
#[derive(Default)]
struct VerifyBudget {
    taken: Mutex<Taken>,
}

#[derive(Default)]
struct Taken {
    global: VecDeque<Instant>,
    rounds: HashMap<U256, VecDeque<Instant>>,
}

fn prune(taken: &mut VecDeque<Instant>, now: Instant) {
    while taken
        .front()
        .is_some_and(|at| now.saturating_duration_since(*at) >= VERIFY_WINDOW)
    {
        taken.pop_front();
    }
}

impl VerifyBudget {
    /// Give back the unit `take` counted at `at`: a proof that verified was bounded by its tag, not
    /// by this budget, which is there for the proofs that do not.
    fn refund(&self, e3_id: U256, at: Instant) {
        let mut taken = lock(&self.taken);
        if let Some(position) = taken.global.iter().position(|held| *held == at) {
            taken.global.remove(position);
        }
        if let Some(round) = taken.rounds.get_mut(&e3_id) {
            if let Some(position) = round.iter().position(|held| *held == at) {
                round.remove(position);
            }
        }
    }

    /// Count one verification for `e3_id`, or say which budget is spent. A refusal counts nothing.
    fn take(&self, e3_id: U256, now: Instant, limits: &StagingLimits) -> Result<(), &'static str> {
        let mut taken = lock(&self.taken);
        if taken.rounds.len() > VERIFY_ROUNDS_BEFORE_SWEEP {
            taken.rounds.retain(|_, round| {
                prune(round, now);
                !round.is_empty()
            });
        }
        prune(&mut taken.global, now);
        let round = taken.rounds.entry(e3_id).or_default();
        prune(round, now);
        if round.len() >= limits.verify_per_round_per_minute as usize {
            return Err(ROUND_BUSY);
        }
        if taken.global.len() >= limits.verify_per_minute as usize {
            return Err(SERVER_BUSY);
        }
        taken
            .rounds
            .get_mut(&e3_id)
            .expect("the round entry was just made")
            .push_back(now);
        taken.global.push_back(now);
        Ok(())
    }

    fn forget(&self, e3_id: U256) {
        lock(&self.taken).rounds.remove(&e3_id);
    }
}

/// The program and input deadline of a round, which do not change once it is requested.
#[derive(Clone, Copy)]
pub(super) struct RoundWindow {
    pub(super) program: Address,
    pub(super) input_end: u64,
    /// Anyone can fill the round's census for free (`StagingPasses::census_is_free`).
    pub(super) free_census: bool,
}

/// What a staging pass is checked against.
pub(super) struct StagingPasses {
    verifier: Arc<dyn PassVerifier>,
    /// The pass limit this server serves (`STAGING_MAX_REQUESTS_PER_SLOT`).
    max_requests: u32,
    chain_id: u64,
    program: Address,
    /// The proof size of the circuit the verification key belongs to.
    proof_bytes: usize,
    /// The program whose rounds are served: what a pass signs, and what bounds a round, depend on it.
    kind: ProgramKind,
    /// The gates that limit how many voters a round can have (`STAGING_GATES`).
    trusted_gates: Vec<B256>,
    refresh_interval: Duration,
    limits: StagingLimits,
    budget: VerifyBudget,
    bad_proofs: BadProofs,
    /// Roots by round, read from the remote chain on demand and kept until the round is released.
    roots: Mutex<HashMap<U256, Arc<RoundRoots>>>,
    windows: Mutex<HashMap<U256, RoundWindow>>,
}

impl StagingPasses {
    pub(super) fn new(
        verifier: Arc<dyn PassVerifier>,
        max_requests: u32,
        chain_id: u64,
        program: Address,
    ) -> Self {
        Self {
            verifier,
            max_requests,
            chain_id,
            program,
            proof_bytes: PROOF_BYTES,
            kind: ProgramKind::Aztec,
            trusted_gates: Vec::new(),
            refresh_interval: ROOT_REFRESH_INTERVAL,
            limits: StagingLimits::default(),
            budget: VerifyBudget::default(),
            bad_proofs: BadProofs::default(),
            roots: Mutex::default(),
            windows: Mutex::default(),
        }
    }

    /// Check the passes of `kind`'s rounds: `aztec-votes` has a circuit of its own (`staging_pass_votes`).
    pub(super) fn for_kind(mut self, kind: ProgramKind) -> Self {
        self.proof_bytes = if kind == ProgramKind::AztecVotes {
            VOTES_PROOF_BYTES
        } else {
            PROOF_BYTES
        };
        self.kind = kind;
        self
    }

    pub(super) fn with_trusted_gates(mut self, gates: Vec<B256>) -> Self {
        self.trusted_gates = gates;
        self
    }

    pub(super) fn with_limits(mut self, limits: StagingLimits) -> Self {
        self.limits = limits;
        self
    }

    #[cfg(test)]
    pub(super) fn with_refresh_interval(mut self, interval: Duration) -> Self {
        self.refresh_interval = interval;
        self
    }

    pub(super) fn cached_window(&self, e3_id: U256) -> Option<RoundWindow> {
        lock(&self.windows).get(&e3_id).copied()
    }

    pub(super) fn cache_window(&self, e3_id: U256, window: RoundWindow) {
        lock(&self.windows).insert(e3_id, window);
    }

    /// Whether anyone can fill the census of a round requested with `custom_params` for free: it accepts
    /// mock documents, or it has gates and none is known to limit its voters. A voter must pass every
    /// gate, so one that does is enough. Only a round of this server's own program has the layout to read.
    pub(super) fn census_is_free(
        &self,
        program: Address,
        custom_params: &[u8],
    ) -> anyhow::Result<bool> {
        if program != self.program {
            return Ok(false);
        }
        match self.kind {
            ProgramKind::Aztec => indexer::allows_mock_documents(custom_params).map_err(from_eyre),
            ProgramKind::AztecGated => Ok(!indexer::round_gates(custom_params)
                .map_err(from_eyre)?
                .iter()
                .any(|gate| self.trusted_gates.contains(gate))),
            ProgramKind::AztecVotes | ProgramKind::AztecList | ProgramKind::Crisp => Ok(false),
        }
    }

    pub(super) fn max_requests(&self) -> u32 {
        self.max_requests
    }

    /// The L1 chain of the program: the scope of a round names it.
    pub(super) fn chain_id(&self) -> u64 {
        self.chain_id
    }

    /// How many registrations the round is known to have had. `None` while the census is unread
    /// or empty: either way the server knows nothing to bound the round by. A voter list has one root
    /// however many addresses it holds, so it has no such bound either.
    pub(super) fn census_size(&self, e3_id: U256) -> Option<u64> {
        if self.kind == ProgramKind::AztecList {
            return None;
        }
        let round = lock(&self.roots).get(&e3_id).cloned()?;
        let roots = lock(&round.roots);
        roots.refreshed_at?;
        Some(roots.census_size() as u64).filter(|size| *size > 0)
    }

    /// How many registrations the round's census has, `None` while it was never read from the chain
    /// (as opposed to read and empty).
    pub(super) fn census_count(&self, e3_id: U256) -> Option<u64> {
        let round = lock(&self.roots).get(&e3_id).cloned()?;
        let roots = lock(&round.roots);
        roots.refreshed_at?;
        Some(roots.census_size() as u64)
    }

    /// Everything the pass states that is a function of the request and the configuration:
    /// well-formed public inputs, the digest of this request, this round and this limit.
    fn screen(
        &self,
        e3_id: U256,
        request: &RemoteInputRequest,
    ) -> anyhow::Result<(StagingPassStatement, Vec<u8>, Vec<u8>)> {
        let pass = &request.staging_pass;
        let (statement, public_inputs) = StagingPassStatement::parse(&pass.public_inputs)
            .map_err(|_| reject_input(MALFORMED))?;
        let proof = hex::decode(pass.proof.strip_prefix("0x").unwrap_or(&pass.proof))
            .ok()
            .filter(|proof| proof.len() == self.proof_bytes)
            .ok_or_else(|| reject_input(MALFORMED))?;

        // A voter list holds wallet addresses, and a wallet signs typed data, not a raw digest.
        let request_digest = if self.kind == ProgramKind::AztecList {
            wallet_staging_request_digest
        } else {
            staging_request_digest
        };
        let digest = request_digest(
            self.chain_id,
            self.program,
            e3_id,
            request.commitment,
            request.slot,
            request.parent_index_plus_one,
        );
        let round_id = e3_id & ((U256::from(1u8) << 96usize) - U256::from(1u8));
        if statement.request_digest != digest || statement.round_id != round_id {
            return Err(reject_input(NOT_FOR_REQUEST));
        }
        if statement.max_requests != self.max_requests {
            return Err(reject_input(WRONG_LIMIT));
        }
        Ok((statement, proof, public_inputs))
    }

    /// Whether a pass may name `root` as the census root of the round.
    ///
    /// The newest root, and one superseded within the grace, are answered from memory while the
    /// last read of the chain is recent. Anything else makes at most one read of the chain per
    /// round at a time and one per `refresh_interval`: a voter who registered a moment ago retries,
    /// while a flood of made-up roots costs the node one read per interval and no more. The same
    /// read keeps "newest" current, because a request that names the previous newest root must
    /// not pass for as long as no one names the new one. It pages the proven blocks from the saved
    /// cursor, then reads the unproven tail to the newest block without saving a position there:
    /// those blocks can be replaced, and a cursor past them would skip their replacements for good.
    async fn has_root(
        &self,
        source: &dyn RemoteInputSource,
        e3_id: U256,
        root: U256,
    ) -> anyhow::Result<RootStanding> {
        let round = Arc::clone(lock(&self.roots).entry(e3_id).or_default());
        let now = Instant::now();
        {
            let roots = lock(&round.roots);
            if roots.is_fresh(now, self.refresh_interval) && roots.accepts(root, now, &self.limits)
            {
                return Ok(RootStanding::Accepted);
            }
        }
        let mut refresh = match round.refresh.try_lock() {
            Ok(refresh) => refresh,
            Err(_) => {
                // Another request is reading the chain. A root that is acceptable by what is known
                // does not wait for it.
                if lock(&round.roots).accepts(root, Instant::now(), &self.limits) {
                    return Ok(RootStanding::Accepted);
                }
                round.refresh.lock().await
            }
        };
        let now = Instant::now();
        if refresh
            .last
            .is_some_and(|last| now.saturating_duration_since(last) < self.refresh_interval)
        {
            return Ok(lock(&round.roots).standing(root, now, &self.limits));
        }
        refresh.last = Some(now);

        let mut newly_proven = Vec::new();
        let mut cursor = refresh.proven_cursor.clone();
        loop {
            let page = source
                .census_roots(e3_id, cursor.as_deref(), true)
                .await
                .map_err(from_eyre)?;
            newly_proven.extend(page.roots);
            if page.scanned_to.is_some() {
                cursor = page.scanned_to;
            }
            if !page.more {
                break;
            }
        }
        let mut read = lock(&round.roots).begin_read(now, self.limits.unproven_root_ttl);
        lock(&round.roots).merge(&mut read, newly_proven, None, now);
        refresh.proven_cursor = cursor.clone();

        let mut tail = Vec::new();
        loop {
            let page = source
                .census_roots(e3_id, cursor.as_deref(), false)
                .await
                .map_err(from_eyre)?;
            tail.extend(page.roots);
            if page.scanned_to.is_some() {
                cursor = page.scanned_to;
            }
            if !page.more {
                break;
            }
        }
        let mut roots = lock(&round.roots);
        roots.merge(&mut read, Vec::new(), Some(tail), now);
        roots.refreshed_at = Some(now);
        Ok(roots.standing(root, now, &self.limits))
    }

    /// Count a verification against the budgets, or refuse to start it.
    fn reserve_verification(&self, e3_id: U256, caller: &str) -> anyhow::Result<Instant> {
        let now = Instant::now();
        if !self.bad_proofs.allows(caller, now) {
            return Err(throttle(TOO_MANY_BAD_PASSES));
        }
        self.budget
            .take(e3_id, now, &self.limits)
            .map_err(throttle)?;
        Ok(now)
    }

    /// A verification came out: a proof that verified gives its unit back, one that did not is
    /// held against its sender.
    fn settle_verification(&self, e3_id: U256, caller: &str, at: Instant, verified: bool) {
        if verified {
            self.budget.refund(e3_id, at);
        } else {
            self.bad_proofs.record(caller, Instant::now());
        }
    }

    /// Forget a finished round's roots.
    pub(super) fn forget(&self, e3_id: U256) {
        lock(&self.roots).remove(&e3_id);
        lock(&self.windows).remove(&e3_id);
        self.budget.forget(e3_id);
    }
}

/// A tag a request holds until its staging is done: kept when the request is refused for
/// something it did wrong, given back when the server failed it.
pub(super) struct StagingTicket {
    pub(super) e3_id: U256,
    pub(super) tag: B256,
}

/// What a taken tag records of its staging: the hash of the ciphertext. The fee ticket issuer reads
/// whether the input it names was committed.
fn tag_value(request: &RemoteInputRequest) -> [u8; 32] {
    keccak256(&request.ciphertext).0
}

/// What the server holds of an accepted staging pass.
pub(in crate::server) struct TagState {
    /// Whether the remote chain accepted the input the pass staged.
    pub(in crate::server) committed: bool,
}

fn tag_key(e3_id: U256, tag: B256) -> [u8; 64] {
    let mut key = [0u8; 64];
    key[..32].copy_from_slice(&e3_id.to_be_bytes::<32>());
    key[32..].copy_from_slice(tag.as_slice());
    key
}

impl AvailabilityService {
    /// Admit a staging request: check its pass, cheapest first, and take its tag.
    ///
    /// The order is the cost: the request's own facts, the round, the census root (a read of the
    /// remote chain only for a root not seen yet), the tag, and last the proof. The tag is taken
    /// after the proof, atomically, so two requests of one pass cannot both stage.
    pub(super) async fn admit_staging_pass(
        &self,
        e3_id: U256,
        request: &RemoteInputRequest,
        ciphertext_hash: B256,
    ) -> anyhow::Result<StagingTicket> {
        let remote = self
            .remote
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this instance does not serve a remote program"))?;
        let passes = &remote.passes;
        let (statement, proof, public_inputs) = passes.screen(e3_id, request)?;

        match passes
            .has_root(remote.source.as_ref(), e3_id, statement.census_root)
            .await?
        {
            RootStanding::Accepted => {}
            RootStanding::Superseded => return Err(reject_input(STALE_ROOT)),
            RootStanding::Unknown => return Err(reject_input(UNKNOWN_ROOT)),
        }
        // The census is known now. A round that stages as much as it could, refuses here, before
        // a tag is taken or a proof is verified, so the pass is not lost and `bb` does not run.
        self.ensure_census_capacity(e3_id, ciphertext_hash, request.ciphertext.len())?;
        let key = tag_key(e3_id, statement.tag);
        if self.staging_tags.contains_key(key)? {
            return Err(reject_input(TAG_USED));
        }
        let reserved = passes.reserve_verification(e3_id, &request.caller)?;
        let verified = passes.verifier.verify(&proof, &public_inputs).await?;
        passes.settle_verification(e3_id, &request.caller, reserved, verified);
        if !verified {
            return Err(reject_input(BAD_PROOF));
        }
        // The tag is the pass's identity; of two requests that both passed the check above, one wins.
        if self
            .staging_tags
            .compare_and_swap(key, None as Option<&[u8]>, Some(&tag_value(request)[..]))?
            .is_err()
        {
            return Err(reject_input(TAG_USED));
        }
        self.staging_tags.flush()?;
        Ok(StagingTicket {
            e3_id,
            tag: statement.tag,
        })
    }

    /// Give a tag back after the server failed a request that was not the caller's fault, so the
    /// caller can retry with the same pass.
    pub(super) fn return_staging_tag(&self, ticket: &StagingTicket) -> anyhow::Result<()> {
        self.staging_tags
            .remove(tag_key(ticket.e3_id, ticket.tag))?;
        self.staging_tags.flush()?;
        Ok(())
    }

    /// The pass limit the SDK has to prove against, when this instance serves a remote program.
    pub fn staging_max_requests(&self) -> Option<u32> {
        self.remote
            .as_ref()
            .map(|remote| remote.passes.max_requests())
    }

    /// What the server holds of the staging pass with `tag` in the round, `None` if it accepted no such
    /// pass: its proof verified and its tag was taken. A tag whose staging then failed for what the
    /// sender did stays taken, so a ticket can follow such a pass; the pass is still one of a
    /// registered slot, and the fee ledger bounds what it gets.
    pub(in crate::server) fn staging_tag_state(
        &self,
        e3_id: U256,
        tag: B256,
    ) -> anyhow::Result<Option<TagState>> {
        let Some(value) = self.staging_tags.get(tag_key(e3_id, tag))? else {
            return Ok(None);
        };
        // A tag taken before the hash was recorded is known, and not known to be committed. A longer value
        // (an earlier release also recorded the slot) starts with the hash.
        if value.len() < 32 {
            return Ok(Some(TagState { committed: false }));
        }
        let content_hash = B256::from_slice(&value[..32]);
        let committed = self
            .staging_expiry
            .get(remote_input::staging_key(e3_id, content_hash))?
            .and_then(|held| remote_input::expiry_of(&held))
            == Some(remote_input::NEVER_EXPIRES);
        Ok(Some(TagState { committed }))
    }

    /// How many registrations the census of the round is known to have, read from the logs of the
    /// remote chain (the unproven tail included) as the staging passes read them, at most every few
    /// seconds for a round. Zero for a round with none; an error for one that could not be read.
    pub(in crate::server) async fn indexed_census_size(&self, e3_id: U256) -> anyhow::Result<u64> {
        let remote = self
            .remote
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this instance does not serve a remote program"))?;
        // A root no census has: the read it forces is what is wanted, not the answer.
        remote
            .passes
            .has_root(remote.source.as_ref(), e3_id, U256::ZERO)
            .await?;
        // A round whose census was never read is unread, not empty: a read that failed leaves it so,
        // and a second request within the refresh interval would otherwise see zero.
        remote.passes.census_count(e3_id).ok_or_else(|| {
            anyhow::anyhow!("the census of the round has not been read from the node yet")
        })
    }

    /// Drop the tags and census roots of a finished round, and the fee tickets counted against them.
    pub(super) fn release_staging_passes(&self, e3_id: U256) -> anyhow::Result<()> {
        if let Some(remote) = &self.remote {
            remote.passes.forget(e3_id);
        }
        self.fee_ledger.forget_round(e3_id, wall_clock_seconds())?;
        for entry in self.staging_tags.scan_prefix(e3_id.to_be_bytes::<32>()) {
            self.staging_tags.remove(entry?.0)?;
        }
        self.staging_tags.flush()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::{data_availability::tests::test_service, models::StagingPassSubmission};
    use crisp_remote_input::CensusRootPage;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A real pass made by `extensions/aztec/sdk/tests/staging-pass.test.ts`
    /// (`WRITE_STAGING_FIXTURE=1`) for the request it names.
    const FIXTURE: &str = include_str!("../../../tests/fixtures/staging_pass.json");
    /// The pass the same test made with `staging_pass_votes`, for the same request.
    const VOTES_FIXTURE: &str = include_str!("../../../tests/fixtures/staging_pass_votes.json");
    /// The pass a voter-list member's wallet signed as typed data, for the same request.
    const LIST_FIXTURE: &str = include_str!("../../../tests/fixtures/staging_pass_list.json");
    const CHAIN_ID: u64 = 11_155_111;

    fn fixture() -> serde_json::Value {
        serde_json::from_str(FIXTURE).unwrap()
    }

    fn e3_id() -> U256 {
        U256::from_str_radix(fixture()["e3_id"].as_str().unwrap(), 10).unwrap()
    }

    fn program() -> Address {
        fixture()["program"].as_str().unwrap().parse().unwrap()
    }

    fn request() -> RemoteInputRequest {
        let fixture = fixture();
        RemoteInputRequest {
            caller: "test".to_owned(),
            e3_id: fixture["e3_id"].as_str().unwrap().to_owned(),
            slot: fixture["slot"].as_str().unwrap().parse().unwrap(),
            ciphertext: b"ciphertext".to_vec(),
            commitment: fixture["ciphertext_commitment"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap(),
            parent_index_plus_one: fixture["parent_index_plus_one"].as_u64().unwrap(),
            staging_pass: serde_json::from_value::<StagingPassSubmission>(
                fixture["staging_pass"].clone(),
            )
            .unwrap(),
        }
    }

    /// The census root the fixture's pass names.
    fn census_root() -> U256 {
        U256::from_str_radix(
            request().staging_pass.public_inputs[0].trim_start_matches("0x"),
            16,
        )
        .unwrap()
    }

    /// A chain whose census roots are `roots`, the first `proven` of them in proven blocks. It
    /// answers one root a page and records each read.
    struct Chain {
        roots: Mutex<Vec<U256>>,
        proven: AtomicUsize,
        reads: Mutex<Vec<(Option<String>, bool)>>,
    }

    impl Chain {
        fn with(roots: Vec<U256>) -> Arc<Self> {
            let proven = roots.len();
            Arc::new(Self {
                roots: Mutex::new(roots),
                proven: AtomicUsize::new(proven),
                reads: Mutex::default(),
            })
        }

        fn reads(&self) -> usize {
            lock(&self.reads).len()
        }
    }

    #[async_trait::async_trait]
    impl RemoteInputSource for Chain {
        async fn fetch_inputs(
            &self,
            _: U256,
            _: Option<&str>,
        ) -> eyre::Result<crisp_remote_input::InputPage> {
            unreachable!("staging reads no inputs")
        }

        async fn census_roots(
            &self,
            _: U256,
            after: Option<&str>,
            proven_only: bool,
        ) -> eyre::Result<CensusRootPage> {
            lock(&self.reads).push((after.map(str::to_owned), proven_only));
            let mut roots = lock(&self.roots).clone();
            if proven_only {
                roots.truncate(self.proven.load(Ordering::SeqCst));
            }
            let next = after.map_or(0, |after| after.parse::<usize>().unwrap() + 1);
            Ok(CensusRootPage {
                roots: roots.get(next).copied().into_iter().collect(),
                scanned_to: (next < roots.len()).then(|| next.to_string()),
                more: next + 1 < roots.len(),
            })
        }

        async fn latest_timestamp(&self) -> eyre::Result<u64> {
            Ok(0)
        }
    }

    /// Accepts or refuses every proof, and counts the checks.
    struct Verdict(bool, AtomicUsize);

    #[async_trait::async_trait]
    impl PassVerifier for Verdict {
        async fn verify(&self, _: &[u8], _: &[u8]) -> anyhow::Result<bool> {
            self.1.fetch_add(1, Ordering::SeqCst);
            Ok(self.0)
        }
    }

    fn service_with(
        chain: Arc<Chain>,
        verifier: Arc<dyn PassVerifier>,
        max_requests: u32,
    ) -> AvailabilityService {
        let mut service = test_service(1024);
        service.remote = Some(RemoteInputs::for_test(
            chain,
            StagingPasses::new(verifier, max_requests, CHAIN_ID, program())
                .with_refresh_interval(Duration::ZERO),
        ));
        service
    }

    fn accepting() -> (Arc<Verdict>, AvailabilityService) {
        let verdict = Arc::new(Verdict(true, AtomicUsize::new(0)));
        let service = service_with(Chain::with(vec![census_root()]), verdict.clone(), 16);
        (verdict, service)
    }

    fn refused(result: anyhow::Result<StagingTicket>) -> &'static str {
        input_rejection_message(&result.err().expect("the pass was admitted"))
            .expect("a refusal of the caller")
    }

    #[tokio::test]
    async fn a_pass_for_the_request_is_admitted_once() {
        let (verdict, service) = accepting();

        service
            .admit_staging_pass(e3_id(), &request(), keccak256(&request().ciphertext))
            .await
            .unwrap();
        assert_eq!(verdict.1.load(Ordering::SeqCst), 1);

        // The same pass again, whatever the bytes: its tag is spent, and the proof is not checked twice.
        assert_eq!(
            refused(
                service
                    .admit_staging_pass(e3_id(), &request(), keccak256(&request().ciphertext))
                    .await
            ),
            TAG_USED
        );
        assert_eq!(verdict.1.load(Ordering::SeqCst), 1);
    }

    /// What the fee ticket issuer reads of an accepted pass: whether the remote chain accepted the
    /// input it staged.
    #[tokio::test]
    async fn an_accepted_tag_remembers_whether_its_input_was_committed() {
        let (_, service) = accepting();
        let request = request();
        let ticket = service
            .admit_staging_pass(e3_id(), &request, keccak256(&request.ciphertext))
            .await
            .unwrap();
        assert!(service
            .staging_tag_state(e3_id(), B256::repeat_byte(0x42))
            .unwrap()
            .is_none());
        let state = service
            .staging_tag_state(e3_id(), ticket.tag)
            .unwrap()
            .unwrap();
        assert!(!state.committed);
        // The ingest marks a staged object whose input the remote chain accepted.
        service
            .staging_expiry
            .insert(
                remote_input::staging_key(e3_id(), keccak256(&request.ciphertext)),
                &u64::MAX.to_be_bytes()[..],
            )
            .unwrap();
        assert!(
            service
                .staging_tag_state(e3_id(), ticket.tag)
                .unwrap()
                .unwrap()
                .committed
        );
        // A tag taken before slots were recorded is still known, without one.
        service
            .staging_tags
            .insert(tag_key(e3_id(), B256::repeat_byte(0x43)), &[1u8][..])
            .unwrap();
        let old = service
            .staging_tag_state(e3_id(), B256::repeat_byte(0x43))
            .unwrap()
            .unwrap();
        assert!(!old.committed);
    }

    #[tokio::test]
    async fn a_pass_made_for_other_bytes_is_refused() {
        let (verdict, service) = accepting();

        let mut other_bytes = request();
        other_bytes.commitment = B256::repeat_byte(0x99);
        assert_eq!(
            refused(
                service
                    .admit_staging_pass(e3_id(), &other_bytes, keccak256(&other_bytes.ciphertext))
                    .await
            ),
            NOT_FOR_REQUEST
        );

        let mut other_slot = request();
        other_slot.slot = Address::repeat_byte(0x42);
        assert_eq!(
            refused(
                service
                    .admit_staging_pass(e3_id(), &other_slot, keccak256(&other_slot.ciphertext))
                    .await
            ),
            NOT_FOR_REQUEST
        );

        let mut other_parent = request();
        other_parent.parent_index_plus_one += 1;
        assert_eq!(
            refused(
                service
                    .admit_staging_pass(e3_id(), &other_parent, keccak256(&other_parent.ciphertext))
                    .await
            ),
            NOT_FOR_REQUEST
        );

        // Another round of the same program: the digest and the round id are the round's.
        let other_round = e3_id() + U256::from(1);
        assert_eq!(
            refused(
                service
                    .admit_staging_pass(other_round, &request(), keccak256(&request().ciphertext))
                    .await
            ),
            NOT_FOR_REQUEST
        );

        // Another program or chain: a service of a different deployment.
        let mut other_program = test_service(1024);
        other_program.remote = Some(RemoteInputs::for_test(
            Chain::with(vec![census_root()]),
            StagingPasses::new(verdict.clone(), 16, CHAIN_ID, Address::repeat_byte(0x11)),
        ));
        assert_eq!(
            refused(
                other_program
                    .admit_staging_pass(e3_id(), &request(), keccak256(&request().ciphertext))
                    .await
            ),
            NOT_FOR_REQUEST
        );

        // Nothing was verified or spent.
        assert_eq!(verdict.1.load(Ordering::SeqCst), 0);
        service
            .admit_staging_pass(e3_id(), &request(), keccak256(&request().ciphertext))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_pass_for_another_limit_is_refused() {
        let verdict = Arc::new(Verdict(true, AtomicUsize::new(0)));
        // The pass was proved for 16; this server allows 8.
        let service = service_with(Chain::with(vec![census_root()]), verdict.clone(), 8);

        assert_eq!(
            refused(
                service
                    .admit_staging_pass(e3_id(), &request(), keccak256(&request().ciphertext))
                    .await
            ),
            WRONG_LIMIT
        );
        assert_eq!(verdict.1.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_malformed_pass_is_refused() {
        let (_, service) = accepting();

        let mut short = request();
        short.staging_pass.public_inputs.pop();
        assert_eq!(
            refused(
                service
                    .admit_staging_pass(e3_id(), &short, keccak256(&short.ciphertext))
                    .await
            ),
            MALFORMED
        );

        let mut not_hex = request();
        not_hex.staging_pass.proof = "0xnothex".into();
        assert_eq!(
            refused(
                service
                    .admit_staging_pass(e3_id(), &not_hex, keccak256(&not_hex.ciphertext))
                    .await
            ),
            MALFORMED
        );

        let mut empty = request();
        empty.staging_pass.proof = "0x".into();
        assert_eq!(
            refused(
                service
                    .admit_staging_pass(e3_id(), &empty, keccak256(&empty.ciphertext))
                    .await
            ),
            MALFORMED
        );

        // A proof of the wrong size cannot verify, so `bb` is never run for it.
        let mut wrong_size = request();
        wrong_size
            .staging_pass
            .proof
            .truncate(wrong_size.staging_pass.proof.len() - 2);
        assert_eq!(
            refused(
                service
                    .admit_staging_pass(e3_id(), &wrong_size, keccak256(&wrong_size.ciphertext))
                    .await
            ),
            MALFORMED
        );
        let mut padded = request();
        padded.staging_pass.proof.push_str("00");
        assert_eq!(
            refused(
                service
                    .admit_staging_pass(e3_id(), &padded, keccak256(&padded.ciphertext))
                    .await
            ),
            MALFORMED
        );

        let mut not_a_field = request();
        not_a_field.staging_pass.public_inputs[5] = format!("0x{}", "ff".repeat(32));
        assert_eq!(
            refused(
                service
                    .admit_staging_pass(e3_id(), &not_a_field, keccak256(&not_a_field.ciphertext))
                    .await
            ),
            MALFORMED
        );
    }

    #[tokio::test]
    async fn a_census_root_the_round_has_not_had_is_refused_until_the_chain_shows_it() {
        let verdict = Arc::new(Verdict(true, AtomicUsize::new(0)));
        // The chain lists two other roots, one a page: both pages are read, and the pass's root is not there.
        let chain = Chain::with(vec![U256::from(1), U256::from(2)]);
        let service = service_with(chain.clone(), verdict.clone(), 16);

        assert_eq!(
            refused(
                service
                    .admit_staging_pass(e3_id(), &request(), keccak256(&request().ciphertext))
                    .await
            ),
            UNKNOWN_ROOT
        );
        assert!(chain.reads() >= 2);
        assert_eq!(verdict.1.load(Ordering::SeqCst), 0);

        // A member registers: the next pass reads only what is new and finds its root.
        lock(&chain.roots).push(census_root());
        service
            .admit_staging_pass(e3_id(), &request(), keccak256(&request().ciphertext))
            .await
            .unwrap();
        assert!(chain.reads() >= 3);
    }

    #[tokio::test]
    async fn a_root_seen_once_is_not_read_again() {
        let chain = Chain::with(vec![census_root()]);
        let verdict = Arc::new(Verdict(true, AtomicUsize::new(0)));
        let mut service = test_service(1024);
        service.remote = Some(RemoteInputs::for_test(
            chain.clone(),
            StagingPasses::new(verdict, 16, CHAIN_ID, program())
                .with_refresh_interval(Duration::from_secs(3600)),
        ));

        service
            .admit_staging_pass(e3_id(), &request(), keccak256(&request().ciphertext))
            .await
            .unwrap();
        let reads = chain.reads();
        // The tag is spent, which is checked after the root: the root came from memory.
        assert_eq!(
            refused(
                service
                    .admit_staging_pass(e3_id(), &request(), keccak256(&request().ciphertext))
                    .await
            ),
            TAG_USED
        );
        assert_eq!(chain.reads(), reads);
    }

    #[tokio::test]
    async fn a_proof_that_does_not_verify_is_refused_and_spends_nothing() {
        let verdict = Arc::new(Verdict(false, AtomicUsize::new(0)));
        let service = service_with(Chain::with(vec![census_root()]), verdict.clone(), 16);

        assert_eq!(
            refused(
                service
                    .admit_staging_pass(e3_id(), &request(), keccak256(&request().ciphertext))
                    .await
            ),
            BAD_PROOF
        );
        // Refused again for the proof, not for a spent tag: a bad proof does not use up the tag.
        assert_eq!(
            refused(
                service
                    .admit_staging_pass(e3_id(), &request(), keccak256(&request().ciphertext))
                    .await
            ),
            BAD_PROOF
        );
        assert_eq!(verdict.1.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn two_requests_of_one_pass_cannot_both_be_admitted() {
        let (_, service) = accepting();

        let (one, two) = (request(), request());
        let (first, second) = tokio::join!(
            service.admit_staging_pass(e3_id(), &one, keccak256(&one.ciphertext)),
            service.admit_staging_pass(e3_id(), &two, keccak256(&two.ciphertext))
        );

        assert_eq!(
            [first.is_ok(), second.is_ok()]
                .iter()
                .filter(|ok| **ok)
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn a_tag_is_given_back_after_a_server_failure_and_dropped_with_its_round() {
        let (_, service) = accepting();

        let ticket = service
            .admit_staging_pass(e3_id(), &request(), keccak256(&request().ciphertext))
            .await
            .unwrap();
        service.return_staging_tag(&ticket).unwrap();
        let ticket = service
            .admit_staging_pass(e3_id(), &request(), keccak256(&request().ciphertext))
            .await
            .unwrap();
        assert_eq!(
            refused(
                service
                    .admit_staging_pass(e3_id(), &request(), keccak256(&request().ciphertext))
                    .await
            ),
            TAG_USED
        );

        service.release_remote_objects(ticket.e3_id).unwrap();
        service
            .admit_staging_pass(e3_id(), &request(), keccak256(&request().ciphertext))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn the_limit_is_served_for_the_sdk() {
        let (_, service) = accepting();
        assert_eq!(service.staging_max_requests(), Some(16));
        assert_eq!(test_service(1).staging_max_requests(), None);
    }

    /// The proven cursor never passes a proven block: a root only an unproven block shows is found
    /// by the tail read, which keeps no position, so the replacement of a dropped block is still read.
    #[tokio::test]
    async fn the_saved_cursor_stays_within_the_proven_blocks() {
        let verdict = Arc::new(Verdict(true, AtomicUsize::new(0)));
        // The pass's root is in an unproven block.
        let chain = Chain::with(vec![U256::from(1), census_root()]);
        chain.proven.store(1, Ordering::SeqCst);
        let service = service_with(chain.clone(), verdict, 16);

        service
            .admit_staging_pass(e3_id(), &request(), keccak256(&request().ciphertext))
            .await
            .unwrap();

        // The unproven block is replaced by another one, which holds the root of a later pass.
        *lock(&chain.roots) = vec![U256::from(1), U256::from(2), census_root()];
        let mut later = request();
        later.staging_pass.public_inputs[5] = format!("0x{}", hex::encode([7u8; 32]));
        let mut other_root = later.staging_pass.public_inputs.clone();
        other_root[0] = format!("0x{}", hex::encode(U256::from(2).to_be_bytes::<32>()));
        later.staging_pass.public_inputs = other_root;
        // Not for this request: it is only here to make the server look for the root.
        let _ = service
            .admit_staging_pass(e3_id(), &later, keccak256(&later.ciphertext))
            .await;

        for (after, proven_only) in lock(&chain.reads).iter() {
            if *proven_only {
                assert!(
                    matches!(after.as_deref(), None | Some("0")),
                    "a proven read resumed from {after:?}"
                );
            }
        }
        // The replacement block was read although an earlier tail read passed its position.
        let passes = &service.remote.as_ref().unwrap().passes;
        let round = Arc::clone(lock(&passes.roots).get(&e3_id()).unwrap());
        let roots = lock(&round.roots);
        assert!(roots
            .unproven
            .iter()
            .any(|entry| entry.root == U256::from(2)));
    }

    #[tokio::test]
    async fn an_unknown_root_costs_the_node_one_read_per_interval() {
        let verdict = Arc::new(Verdict(true, AtomicUsize::new(0)));
        let chain = Chain::with(vec![U256::from(1)]);
        let mut service = test_service(1024);
        service.remote = Some(RemoteInputs::for_test(
            chain.clone(),
            StagingPasses::new(verdict, 16, CHAIN_ID, program())
                .with_refresh_interval(Duration::from_secs(3600)),
        ));

        assert_eq!(
            refused(
                service
                    .admit_staging_pass(e3_id(), &request(), keccak256(&request().ciphertext))
                    .await
            ),
            UNKNOWN_ROOT
        );
        let reads = chain.reads();
        assert!(reads > 0);

        // The root appears, but the round was read a moment ago: no node call, still unknown.
        lock(&chain.roots).push(census_root());
        for _ in 0..5 {
            assert_eq!(
                refused(
                    service
                        .admit_staging_pass(e3_id(), &request(), keccak256(&request().ciphertext))
                        .await
                ),
                UNKNOWN_ROOT
            );
        }
        assert_eq!(chain.reads(), reads);
    }

    /// A known root is answered while another request's read of the chain is still going.
    #[tokio::test]
    async fn a_known_root_does_not_wait_for_a_refresh() {
        let verdict = Arc::new(Verdict(true, AtomicUsize::new(0)));
        let service = service_with(Chain::with(vec![census_root()]), verdict, 16);
        service
            .admit_staging_pass(e3_id(), &request(), keccak256(&request().ciphertext))
            .await
            .unwrap();

        let passes = &service.remote.as_ref().unwrap().passes;
        let round = Arc::clone(lock(&passes.roots).get(&e3_id()).unwrap());
        let _refreshing = round.refresh.lock().await;
        let source = Chain::with(vec![]);
        let known = tokio::time::timeout(
            Duration::from_secs(1),
            passes.has_root(source.as_ref(), e3_id(), census_root()),
        )
        .await;
        assert_eq!(known.unwrap().unwrap(), RootStanding::Accepted);
        assert_eq!(source.reads(), 0);
    }

    fn limits(grace: u64, unproven_ttl: u64) -> StagingLimits {
        StagingLimits {
            root_grace: Duration::from_secs(grace),
            unproven_root_ttl: Duration::from_secs(unproven_ttl),
            ..StagingLimits::default()
        }
    }

    fn roots(values: &[u64]) -> Vec<U256> {
        values.iter().copied().map(U256::from).collect()
    }

    /// A set whose chain read finished at `at`.
    fn read(set: &mut RootSet, proven: &[u64], tail: &[u64], at: Instant, limits: &StagingLimits) {
        let mut started = set.begin_read(at, limits.unproven_root_ttl);
        set.merge(&mut started, roots(proven), None, at);
        set.merge(&mut started, Vec::new(), Some(roots(tail)), at);
        set.refreshed_at = Some(at);
    }

    /// STG-2: a root says how large the sender's census was, so only the newest is accepted, and
    /// an older one for a short grace after a newer one appeared.
    #[test]
    fn only_the_newest_root_and_one_superseded_within_the_grace_pass() {
        let limits = limits(100, 300);
        let t0 = Instant::now();
        let at = |seconds: u64| t0 + Duration::from_secs(seconds);
        let mut set = RootSet::default();

        // The first read of a round: its history is old, only its newest root passes.
        read(&mut set, &[1, 2, 3], &[], t0, &limits);
        assert!(set.accepts(U256::from(3), at(0), &limits));
        assert!(!set.accepts(U256::from(2), at(0), &limits));
        assert!(!set.accepts(U256::from(1), at(0), &limits));
        assert!(!set.accepts(U256::from(99), at(0), &limits));
        // A root the round had is told apart from one it never had: the sender re-proves in one
        // case and retries the same pass in the other.
        assert_eq!(
            set.standing(U256::from(2), at(0), &limits),
            RootStanding::Superseded
        );
        assert_eq!(
            set.standing(U256::from(99), at(0), &limits),
            RootStanding::Unknown
        );

        // A member registers. The previous root still passes for the grace, older ones do not.
        read(&mut set, &[4], &[], at(10), &limits);
        assert!(set.accepts(U256::from(4), at(10), &limits));
        assert!(set.accepts(U256::from(3), at(10), &limits));
        assert!(set.accepts(U256::from(3), at(109), &limits));
        assert!(!set.accepts(U256::from(3), at(110), &limits));
        assert!(!set.accepts(U256::from(2), at(10), &limits));
        assert!(set.accepts(U256::from(4), at(5_000), &limits));
    }

    /// The two phases of one read share what the read started from: the first read of a round,
    /// with proven and unproven roots, still accepts only the newest root.
    #[test]
    fn a_first_read_with_proven_and_unproven_roots_accepts_only_the_newest() {
        let limits = limits(100, 300);
        let t0 = Instant::now();
        let mut set = RootSet::default();

        read(&mut set, &[1, 2], &[3, 4], t0, &limits);

        assert!(set.accepts(U256::from(4), t0, &limits));
        for root in [1, 2, 3] {
            assert_eq!(
                set.standing(U256::from(root), t0, &limits),
                RootStanding::Superseded,
                "root {root}"
            );
        }
    }

    /// A later read that brings both proven and unproven roots supersedes the newest root of the
    /// read before it and every root in between.
    #[test]
    fn a_later_read_supersedes_the_previous_newest_and_the_roots_in_between() {
        let limits = limits(100, 300);
        let t0 = Instant::now();
        let later = t0 + Duration::from_secs(10);
        let mut set = RootSet::default();
        read(&mut set, &[1], &[], t0, &limits);

        read(&mut set, &[2], &[3, 4], later, &limits);

        for root in [1, 2, 3, 4] {
            assert!(set.accepts(U256::from(root), later, &limits), "root {root}");
        }
        let expired = later + Duration::from_secs(100);
        assert!(set.accepts(U256::from(4), expired, &limits));
        for root in [1, 2, 3] {
            assert!(
                !set.accepts(U256::from(root), expired, &limits),
                "root {root}"
            );
        }
    }

    #[test]
    fn several_registrations_between_two_reads_are_all_superseded_now() {
        let limits = limits(100, 300);
        let t0 = Instant::now();
        let mut set = RootSet::default();
        read(&mut set, &[1], &[], t0, &limits);

        let later = t0 + Duration::from_secs(20);
        read(&mut set, &[2, 3, 4], &[], later, &limits);

        for root in [1, 2, 3, 4] {
            assert!(set.accepts(U256::from(root), later, &limits));
        }
        let expired = later + Duration::from_secs(100);
        assert!(set.accepts(U256::from(4), expired, &limits));
        for root in [1, 2, 3] {
            assert!(!set.accepts(U256::from(root), expired, &limits));
        }
    }

    #[test]
    fn no_grace_leaves_only_the_newest_root() {
        let limits = limits(0, 300);
        let t0 = Instant::now();
        let mut set = RootSet::default();
        read(&mut set, &[1], &[], t0, &limits);
        read(&mut set, &[2], &[], t0, &limits);

        assert!(set.accepts(U256::from(2), t0, &limits));
        assert!(!set.accepts(U256::from(1), t0, &limits));
    }

    /// STG-5: a root of a block the node can still replace is kept apart, lapses, and is promoted
    /// once a proven block shows it.
    #[test]
    fn an_unproven_root_lapses_and_is_promoted_once_proven() {
        let limits = limits(100, 300);
        let t0 = Instant::now();
        let at = |seconds: u64| t0 + Duration::from_secs(seconds);
        let mut set = RootSet::default();

        read(&mut set, &[1], &[2], t0, &limits);
        assert!(set.accepts(U256::from(2), at(0), &limits));
        assert_eq!(set.proven.len(), 1);
        assert_eq!(set.unproven.len(), 1);
        // No read confirmed it for longer than the ttl: it no longer passes, the proven root does.
        assert!(!set.accepts(U256::from(2), at(301), &limits));
        assert!(set.accepts(U256::from(1), at(301), &limits));

        // A proven block shows it: it is permanent now and leaves the unproven set.
        read(&mut set, &[2], &[], at(400), &limits);
        assert!(set.unproven.is_empty());
        assert_eq!(set.proven.len(), 2);
        assert!(set.accepts(U256::from(2), at(10_000), &limits));
    }

    #[test]
    fn an_unproven_root_that_the_chain_dropped_stops_passing_at_the_next_read() {
        let limits = limits(100, 300);
        let t0 = Instant::now();
        let mut set = RootSet::default();
        read(&mut set, &[1], &[2], t0, &limits);
        assert!(set.accepts(U256::from(2), t0, &limits));

        // The block of root 2 was replaced by one with another registration.
        let later = t0 + Duration::from_secs(10);
        read(&mut set, &[], &[3], later, &limits);
        assert!(!set.accepts(U256::from(2), later, &limits));
        assert!(set.accepts(U256::from(3), later, &limits));
        // The root before the dropped one was already old at the first read, so it does not pass.
        assert!(!set.accepts(U256::from(1), later, &limits));
        assert_eq!(set.census_size(), 2);
    }

    /// The chain answers, and the server keeps "newest" current by itself: a request that names the
    /// previous newest root must not keep passing for as long as nobody names the new one.
    #[tokio::test]
    async fn with_no_grace_the_previous_root_is_stale_at_once() {
        let verdict = Arc::new(Verdict(true, AtomicUsize::new(0)));
        let chain = Chain::with(vec![census_root()]);
        let mut service = test_service(1024);
        service.remote = Some(RemoteInputs::for_test(
            chain.clone(),
            StagingPasses::new(verdict.clone(), 16, CHAIN_ID, program())
                .with_limits(limits(0, 300))
                .with_refresh_interval(Duration::ZERO),
        ));
        let passes = &service.remote.as_ref().unwrap().passes;
        assert_eq!(
            passes
                .has_root(chain.as_ref(), e3_id(), census_root())
                .await
                .unwrap(),
            RootStanding::Accepted
        );

        // Another member registers; with no grace the pass's root is stale at once.
        lock(&chain.roots).push(U256::from(99));
        assert_eq!(
            refused(
                service
                    .admit_staging_pass(e3_id(), &request(), keccak256(&request().ciphertext))
                    .await
            ),
            STALE_ROOT
        );
        assert_eq!(verdict.1.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_sender_that_proved_against_the_previous_root_still_passes_within_the_grace() {
        let verdict = Arc::new(Verdict(true, AtomicUsize::new(0)));
        let chain = Chain::with(vec![census_root()]);
        let service = service_with(chain.clone(), verdict, 16);
        let passes = &service.remote.as_ref().unwrap().passes;
        passes
            .has_root(chain.as_ref(), e3_id(), census_root())
            .await
            .unwrap();

        lock(&chain.roots).push(U256::from(99));

        service
            .admit_staging_pass(e3_id(), &request(), keccak256(&request().ciphertext))
            .await
            .unwrap();
    }

    /// The history of a round the server meets for the first time does not pass: the server cannot
    /// tell how long ago those roots were superseded.
    #[tokio::test]
    async fn a_root_that_was_already_old_when_the_round_was_first_read_is_refused() {
        let verdict = Arc::new(Verdict(true, AtomicUsize::new(0)));
        let chain = Chain::with(vec![census_root(), U256::from(99)]);
        let service = service_with(chain, verdict.clone(), 16);

        assert_eq!(
            refused(
                service
                    .admit_staging_pass(e3_id(), &request(), keccak256(&request().ciphertext))
                    .await
            ),
            STALE_ROOT
        );
        assert_eq!(verdict.1.load(Ordering::SeqCst), 0);
    }

    /// STG-4: the verification is rationed, before it runs and whatever the proof turns out to be.
    #[tokio::test]
    async fn junk_proofs_are_rationed_before_they_reach_the_verifier() {
        let verdict = Arc::new(Verdict(false, AtomicUsize::new(0)));
        let mut service = test_service(1024);
        service.remote = Some(RemoteInputs::for_test(
            Chain::with(vec![census_root()]),
            StagingPasses::new(verdict.clone(), 16, CHAIN_ID, program()).with_limits(
                StagingLimits {
                    verify_per_minute: 2,
                    ..StagingLimits::default()
                },
            ),
        ));

        for _ in 0..2 {
            assert_eq!(
                refused(
                    service
                        .admit_staging_pass(e3_id(), &request(), keccak256(&request().ciphertext))
                        .await
                ),
                BAD_PROOF
            );
        }
        let error = service
            .admit_staging_pass(e3_id(), &request(), keccak256(&request().ciphertext))
            .await
            .err()
            .expect("the third verification was started");
        assert_eq!(throttled_message(&error), Some(SERVER_BUSY));
        // Not the caller's fault and not a lost pass: no tag is spent, the verifier did not run.
        assert!(input_rejection_message(&error).is_none());
        assert_eq!(verdict.1.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_round_cannot_use_the_whole_verification_budget() {
        let limits = StagingLimits {
            verify_per_minute: 3,
            verify_per_round_per_minute: 2,
            ..StagingLimits::default()
        };
        let budget = VerifyBudget::default();
        let (busy, other) = (U256::from(1), U256::from(2));
        let t0 = Instant::now();

        budget.take(busy, t0, &limits).unwrap();
        budget.take(busy, t0, &limits).unwrap();
        assert_eq!(budget.take(busy, t0, &limits), Err(ROUND_BUSY));
        // The refusal took nothing from the overall budget: another round still has its share.
        budget.take(other, t0, &limits).unwrap();
        assert_eq!(budget.take(other, t0, &limits), Err(SERVER_BUSY));
        assert_eq!(budget.take(busy, t0, &limits), Err(ROUND_BUSY));

        // A minute later the window has slid past all of it.
        let later = t0 + VERIFY_WINDOW;
        budget.take(busy, later, &limits).unwrap();
        budget.take(other, later, &limits).unwrap();
    }

    /// STG-1: the census bounds what a round may stage: its registrations, each limited to
    /// `max_requests` objects of the largest size.
    #[tokio::test]
    async fn a_round_may_stage_no_more_than_its_census_could() {
        let object = e3_data_availability::MAX_OBJECT_BYTES;
        let chain = Chain::with(vec![census_root()]);
        let mut service = test_service(1 << 30);
        service.remote = Some(RemoteInputs::for_test(
            chain.clone(),
            StagingPasses::new(
                Arc::new(Verdict(true, AtomicUsize::new(0))),
                1,
                CHAIN_ID,
                program(),
            )
            .with_refresh_interval(Duration::ZERO),
        ));
        let passes = Arc::clone(&service.remote.as_ref().unwrap().passes);
        let hash = |byte: u8| B256::repeat_byte(byte);

        // Before the census is read only the round's share bounds it.
        service
            .ensure_remote_capacity(e3_id(), hash(1), object)
            .unwrap();
        service
            .ensure_census_capacity(e3_id(), hash(1), object)
            .unwrap();
        assert_eq!(passes.census_size(e3_id()), None);

        // One registration, one request: one object.
        passes
            .has_root(chain.as_ref(), e3_id(), census_root())
            .await
            .unwrap();
        assert_eq!(passes.census_size(e3_id()), Some(1));
        service
            .admit_remote_object(e3_id(), hash(1), &vec![1u8; object], 100)
            .unwrap();
        assert!(service
            .ensure_census_capacity(e3_id(), hash(2), 1)
            .unwrap_err()
            .to_string()
            .contains("registrations"));
        // The share and the allowance still have room: only the census bound is reached.
        service.ensure_remote_capacity(e3_id(), hash(2), 1).unwrap();

        // A second registration doubles it.
        lock(&chain.roots).push(U256::from(99));
        passes
            .has_root(chain.as_ref(), e3_id(), U256::from(99))
            .await
            .unwrap();
        assert_eq!(passes.census_size(e3_id()), Some(2));
        service
            .admit_remote_object(e3_id(), hash(2), &vec![2u8; object], 100)
            .unwrap();
        assert!(service.ensure_census_capacity(e3_id(), hash(3), 1).is_err());
    }

    /// A census the server read as empty, or has not read, bounds nothing: a request for a round
    /// whose first member registers a moment later is not refused for it.
    #[tokio::test]
    async fn an_empty_census_does_not_bound_the_round_and_the_first_registration_is_staged() {
        let chain = Chain::with(vec![]);
        let verdict = Arc::new(Verdict(true, AtomicUsize::new(0)));
        let mut service = test_service(1 << 30);
        service.remote = Some(RemoteInputs::for_test(
            chain.clone(),
            StagingPasses::new(verdict.clone(), 16, CHAIN_ID, program())
                .with_refresh_interval(Duration::ZERO),
        ));
        let passes = Arc::clone(&service.remote.as_ref().unwrap().passes);
        let object = e3_data_availability::MAX_OBJECT_BYTES;
        let hash = B256::repeat_byte(1);

        // The census is read, and it is empty: the pass is refused for its root, not for storage.
        assert_eq!(
            refused(
                service
                    .admit_staging_pass(e3_id(), &request(), keccak256(&request().ciphertext))
                    .await
            ),
            UNKNOWN_ROOT
        );
        assert_eq!(passes.census_size(e3_id()), None);
        service
            .ensure_remote_capacity(e3_id(), hash, object)
            .unwrap();
        service
            .ensure_census_capacity(e3_id(), hash, object)
            .unwrap();

        // The first member registers: the same request is admitted.
        lock(&chain.roots).push(census_root());
        service
            .admit_staging_pass(e3_id(), &request(), keccak256(&request().ciphertext))
            .await
            .unwrap();
        assert_eq!(passes.census_size(e3_id()), Some(1));
        service
            .ensure_census_capacity(e3_id(), hash, object)
            .unwrap();
    }

    /// The whole entry point, in the order a request meets it: a round whose census reads as empty
    /// is refused for its root, and the first registration's request then gets past the capacity
    /// pre-check and the pass check to the part that needs the chain (`attest_staged`), with its
    /// tag given back.
    #[tokio::test]
    async fn the_first_registration_is_not_refused_for_storage_at_the_entry_point() {
        let chain = Chain::with(vec![]);
        let verdict = Arc::new(Verdict(true, AtomicUsize::new(0)));
        let mut service = test_service(1 << 30);
        service.remote = Some(RemoteInputs::for_test(
            chain.clone(),
            StagingPasses::new(verdict.clone(), 16, CHAIN_ID, program())
                .with_refresh_interval(Duration::ZERO),
        ));
        service
            .round_records
            .insert(
                format!("{}{}", crate::server::repo::CRISP_KEY_PREFIX, e3_id()),
                &b"round"[..],
            )
            .unwrap();
        service.remote.as_ref().unwrap().passes.cache_window(
            e3_id(),
            RoundWindow {
                program: Address::ZERO,
                input_end: wall_clock_seconds() + 3600,
                free_census: false,
            },
        );

        let error = service.stage_remote_input(request()).await.unwrap_err();
        assert_eq!(input_rejection_message(&error), Some(UNKNOWN_ROOT));

        // The member registers. The next request passes every check that needs no chain read: it
        // fails only at the read of Interfold, which the test has no node for, and gets its tag back.
        lock(&chain.roots).push(census_root());
        let error = service.stage_remote_input(request()).await.unwrap_err();
        assert!(input_rejection_message(&error).is_none(), "{error:#}");
        let text = format!("{error:#}");
        assert!(
            !text.contains("quota") && !text.contains("registrations"),
            "{text}"
        );
        assert_eq!(verdict.1.load(Ordering::SeqCst), 1);
        assert!(service.staging_tags.is_empty());
    }

    /// The census bound is applied once the census is known, before a tag is taken or a proof is
    /// verified.
    #[tokio::test]
    async fn a_round_at_its_census_bound_is_refused_before_the_proof_and_keeps_the_pass() {
        let object = e3_data_availability::MAX_OBJECT_BYTES;
        let verdict = Arc::new(Verdict(true, AtomicUsize::new(0)));
        let mut service = test_service(1 << 30);
        service.remote = Some(RemoteInputs::for_test(
            Chain::with(vec![census_root()]),
            StagingPasses::new(verdict.clone(), 16, CHAIN_ID, program())
                .with_refresh_interval(Duration::ZERO),
        ));
        // One registration, 16 requests: 16 objects of the largest size, already staged.
        for byte in 0..16u8 {
            service
                .admit_remote_object(e3_id(), B256::repeat_byte(byte), &vec![byte; object], 100)
                .unwrap();
        }

        let error = service
            .admit_staging_pass(e3_id(), &request(), keccak256(&request().ciphertext))
            .await
            .err()
            .expect("the round is at its census bound");

        assert!(error.to_string().contains("registrations"), "{error}");
        assert!(input_rejection_message(&error).is_none());
        assert_eq!(verdict.1.load(Ordering::SeqCst), 0);
        assert!(service.staging_tags.is_empty());
    }

    #[test]
    fn mock_documents_are_read_from_a_round_of_the_servers_own_program() {
        use alloy::sol_types::{sol_data, SolType};
        type Params = (
            sol_data::Uint<256>,
            sol_data::Uint<256>,
            sol_data::Uint<256>,
            sol_data::Bool,
            sol_data::Uint<8>,
            sol_data::Array<sol_data::String>,
            sol_data::Uint<256>,
        );
        let params = |allow: bool| {
            <Params as SolType>::abi_encode_params(&(
                U256::from(4),
                U256::from(10),
                U256::from(18),
                allow,
                0u8,
                Vec::<String>::new(),
                U256::ZERO,
            ))
        };
        let passes = StagingPasses::new(
            Arc::new(Verdict(true, AtomicUsize::new(0))),
            16,
            CHAIN_ID,
            program(),
        );

        assert!(passes.census_is_free(program(), &params(true)).unwrap());
        assert!(!passes.census_is_free(program(), &params(false)).unwrap());
        assert!(passes.census_is_free(program(), &[0u8; 5]).is_err());
        // The parameters of another program's round are not this layout and not our business.
        assert!(!passes
            .census_is_free(Address::repeat_byte(0x22), &[0u8; 5])
            .unwrap());
        // `CRISPAztecVotesProgram` has no documents to mock.
        let votes = StagingPasses::new(
            Arc::new(Verdict(true, AtomicUsize::new(0))),
            16,
            CHAIN_ID,
            program(),
        )
        .for_kind(ProgramKind::AztecVotes);
        assert!(!votes.census_is_free(program(), &params(true)).unwrap());
    }

    /// Anyone can request a round with a gate of their own that lets everyone in.
    #[test]
    fn a_round_without_a_trusted_gate_has_a_free_census() {
        let (list, open) = (B256::repeat_byte(0x11), B256::repeat_byte(0x12));
        let passes = |trusted: Vec<B256>| {
            StagingPasses::new(
                Arc::new(Verdict(true, AtomicUsize::new(0))),
                16,
                CHAIN_ID,
                program(),
            )
            .for_kind(ProgramKind::AztecGated)
            .with_trusted_gates(trusted)
        };
        let free = |trusted: Vec<B256>, gates: &[B256]| {
            passes(trusted)
                .census_is_free(program(), &indexer::gated_params(gates))
                .unwrap()
        };

        assert!(!free(vec![list], &[list]));
        // A voter has to pass both, so the trusted one still limits the census.
        assert!(!free(vec![list], &[open, list]));
        assert!(free(vec![list], &[open]));
        assert!(free(vec![], &[list]));
        assert!(passes(vec![list])
            .census_is_free(program(), &[0u8; 5])
            .is_err());
        assert!(!passes(vec![list])
            .census_is_free(Address::repeat_byte(0x22), &[0u8; 5])
            .unwrap());
    }

    /// With no slot free the request is turned away, not queued without bound.
    #[tokio::test(start_paused = true)]
    async fn a_busy_verifier_turns_requests_away() {
        let verifier = BbVerifier {
            bb: "bb".into(),
            vk: "vk".into(),
            crs: None,
            slots: Semaphore::new(0),
        };
        let error = verifier.verify(&[0; 8], &[0; 8]).await.unwrap_err();
        assert!(error.to_string().contains("busy"));
        // A server-side failure, not a refusal of the caller: it answers 503 and spends nothing.
        assert!(input_rejection_message(&error).is_none());
    }

    #[test]
    fn the_verifier_refuses_a_missing_key_and_a_bb_of_another_version() {
        let dir =
            std::env::temp_dir().join(format!("crisp-vk-test-{:016x}", rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let vk = dir.join("vk");
        std::fs::write(&vk, [1u8]).unwrap();
        let vk = vk.to_str().unwrap();

        // `echo --version` prints `--version`, which is not the pinned version.
        assert!(BbVerifier::new("echo", vk, None).is_err());
        assert!(BbVerifier::new("echo", dir.join("missing").to_str().unwrap(), None).is_err());
        assert!(BbVerifier::new("/nonexistent/bb", vk, None).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn bb() -> String {
        std::env::var("BB_BINARY_PATH").unwrap_or_else(|_| "bb".into())
    }

    fn real_verifier() -> BbVerifier {
        let vk = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../extensions/core/circuits/staging_pass/compiled/staging_pass.vk"
        );
        BbVerifier::new(&bb(), vk, None).unwrap()
    }

    /// The pass of the fixture, in the bytes `bb verify` takes.
    fn real_pass() -> (Vec<u8>, Vec<u8>) {
        let pass = request().staging_pass;
        let (_, inputs) = StagingPassStatement::parse(&pass.public_inputs).unwrap();
        (
            hex::decode(pass.proof.trim_start_matches("0x")).unwrap(),
            inputs,
        )
    }

    /// Needs bb 6.0.0 (`BB_BINARY_PATH`, default `bb` on the PATH): `cargo test -p crisp -- --ignored staging_pass`.
    #[tokio::test]
    #[ignore = "needs the bb 6.0.0 binary"]
    async fn bb_accepts_the_sdks_pass_and_refuses_a_tampered_one() {
        let verifier = real_verifier();
        let (proof, inputs) = real_pass();
        assert!(verifier.verify(&proof, &inputs).await.unwrap());

        let mut flipped = proof.clone();
        flipped[proof.len() / 2] ^= 1;
        assert!(!verifier.verify(&flipped, &inputs).await.unwrap());

        // Public inputs the proof was not made for: the tag, the digest, the root.
        for field in [5usize, 3, 0] {
            let mut tampered = inputs.clone();
            tampered[field * 32 + 31] ^= 1;
            assert!(!verifier.verify(&proof, &tampered).await.unwrap());
        }
        assert!(!verifier
            .verify(&proof[..proof.len() - 32], &inputs)
            .await
            .unwrap());
    }

    /// The whole check with the real verifier: the SDK's pass for its request is admitted, a tampered
    /// proof of the same request is refused for its proof.
    #[tokio::test]
    #[ignore = "needs the bb 6.0.0 binary"]
    async fn the_sdks_pass_is_admitted_with_the_real_verifier() {
        let chain = Chain::with(vec![census_root()]);
        let mut service = test_service(1024);
        service.remote = Some(RemoteInputs::for_test(
            chain,
            StagingPasses::new(Arc::new(real_verifier()), 16, CHAIN_ID, program()),
        ));

        let mut tampered = request();
        let mut proof = hex::decode(tampered.staging_pass.proof.trim_start_matches("0x")).unwrap();
        proof[100] ^= 1;
        tampered.staging_pass.proof = format!("0x{}", hex::encode(proof));
        assert_eq!(
            refused(
                service
                    .admit_staging_pass(e3_id(), &tampered, keccak256(&tampered.ciphertext))
                    .await
            ),
            BAD_PROOF
        );

        service
            .admit_staging_pass(e3_id(), &request(), keccak256(&request().ciphertext))
            .await
            .unwrap();
    }

    /// The fixture's request with the votes pass.
    fn votes_request() -> RemoteInputRequest {
        let fixture: serde_json::Value = serde_json::from_str(VOTES_FIXTURE).unwrap();
        RemoteInputRequest {
            staging_pass: serde_json::from_value(fixture["staging_pass"].clone()).unwrap(),
            ..request()
        }
    }

    /// A server of `PROGRAM_KIND=aztec-votes` whose chain has the staging root of `votes_request`.
    fn votes_service(verifier: Arc<dyn PassVerifier>) -> AvailabilityService {
        let root = U256::from_str_radix(
            votes_request().staging_pass.public_inputs[0].trim_start_matches("0x"),
            16,
        )
        .unwrap();
        let mut service = test_service(1024);
        service.remote = Some(RemoteInputs::for_test(
            Chain::with(vec![root]),
            StagingPasses::new(verifier, 16, CHAIN_ID, program()).for_kind(ProgramKind::AztecVotes),
        ));
        service
    }

    #[tokio::test]
    async fn each_kind_takes_only_the_pass_of_its_own_circuit() {
        let votes = votes_service(Arc::new(Verdict(true, AtomicUsize::new(0))));
        assert_eq!(
            refused(
                votes
                    .admit_staging_pass(e3_id(), &request(), keccak256(&request().ciphertext))
                    .await
            ),
            MALFORMED
        );
        votes
            .admit_staging_pass(
                e3_id(),
                &votes_request(),
                keccak256(&votes_request().ciphertext),
            )
            .await
            .unwrap();

        let (_, passport) = accepting();
        assert_eq!(
            refused(
                passport
                    .admit_staging_pass(
                        e3_id(),
                        &votes_request(),
                        keccak256(&votes_request().ciphertext)
                    )
                    .await
            ),
            MALFORMED
        );
    }

    /// The pass a member of a voter list makes for the same request, signed as typed data by its wallet.
    fn list_request() -> RemoteInputRequest {
        let fixture: serde_json::Value = serde_json::from_str(LIST_FIXTURE).unwrap();
        RemoteInputRequest {
            staging_pass: serde_json::from_value(fixture["staging_pass"].clone()).unwrap(),
            ..request()
        }
    }

    /// A server of `PROGRAM_KIND=aztec-list` whose chain has the list root of `list_request`.
    fn list_service(verifier: Arc<dyn PassVerifier>) -> AvailabilityService {
        let root = U256::from_str_radix(
            list_request().staging_pass.public_inputs[0].trim_start_matches("0x"),
            16,
        )
        .unwrap();
        let mut service = test_service(1024);
        service.remote = Some(RemoteInputs::for_test(
            Chain::with(vec![root]),
            StagingPasses::new(verifier, 16, CHAIN_ID, program()).for_kind(ProgramKind::AztecList),
        ));
        service
    }

    #[tokio::test]
    async fn a_voter_list_takes_the_typed_data_pass_and_other_rounds_do_not() {
        let list = list_service(Arc::new(Verdict(true, AtomicUsize::new(0))));
        assert_eq!(
            refused(
                list.admit_staging_pass(e3_id(), &request(), keccak256(&request().ciphertext))
                    .await
            ),
            NOT_FOR_REQUEST
        );
        list.admit_staging_pass(
            e3_id(),
            &list_request(),
            keccak256(&list_request().ciphertext),
        )
        .await
        .unwrap();
        // One root says nothing about how many addresses the list holds, so it bounds nothing.
        let passes = &list.remote.as_ref().unwrap().passes;
        assert_eq!(passes.census_count(e3_id()), Some(1));
        assert_eq!(passes.census_size(e3_id()), None);

        let (_, passport) = accepting();
        assert_eq!(
            refused(
                passport
                    .admit_staging_pass(
                        e3_id(),
                        &list_request(),
                        keccak256(&list_request().ciphertext)
                    )
                    .await
            ),
            NOT_FOR_REQUEST
        );
    }

    #[tokio::test]
    #[ignore = "needs the bb 6.0.0 binary"]
    async fn the_sdks_list_pass_is_admitted_with_the_real_verifier() {
        list_service(Arc::new(real_verifier()))
            .admit_staging_pass(
                e3_id(),
                &list_request(),
                keccak256(&list_request().ciphertext),
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "needs the bb 6.0.0 binary"]
    async fn the_sdks_votes_pass_is_admitted_with_the_real_verifier() {
        let vk = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../extensions/core/circuits/staging_pass_votes/compiled/staging_pass_votes.vk"
        );
        let service = votes_service(Arc::new(BbVerifier::new(&bb(), vk, None).unwrap()));
        service
            .admit_staging_pass(
                e3_id(),
                &votes_request(),
                keccak256(&votes_request().ciphertext),
            )
            .await
            .unwrap();
    }

    /// Junk passes need only public data, so the verification budget cannot be what stops them: one
    /// address that sends proofs that fail is refused unchecked after a few, and an honest voter's
    /// pass is still verified. (Many addresses can still spend the round's budget, which is the size
    /// of what the host can verify, not of an address's allowance.)
    #[tokio::test]
    async fn junk_passes_from_one_address_are_cut_off_before_they_spend_the_rounds_verifications() {
        let verdict = Arc::new(Verdict(false, AtomicUsize::new(0)));
        let service = service_with(Chain::with(vec![census_root()]), verdict.clone(), 16);
        for junk_tag in 0..BAD_PROOFS_PER_ADDRESS + 40 {
            let mut junk = request();
            junk.caller = "junk".to_owned();
            junk.staging_pass.public_inputs[5] = format!("0x{:064x}", 1_000 + junk_tag);
            junk.staging_pass.proof = format!("0x{}", "00".repeat(PROOF_BYTES));
            let refusal = service
                .admit_staging_pass(e3_id(), &junk, keccak256(&junk.ciphertext))
                .await
                .err()
                .expect("junk is not admitted");
            if junk_tag < BAD_PROOFS_PER_ADDRESS {
                assert_eq!(input_rejection_message(&refusal), Some(BAD_PROOF));
            } else {
                assert_eq!(throttled_message(&refusal), Some(TOO_MANY_BAD_PASSES));
            }
        }
        assert_eq!(verdict.1.load(Ordering::SeqCst), BAD_PROOFS_PER_ADDRESS);
        // The honest voter's pass is checked (and refused here only because this verdict says no).
        let honest = service
            .admit_staging_pass(e3_id(), &request(), keccak256(&request().ciphertext))
            .await
            .err()
            .expect("the stub verifier refuses every proof");
        assert_eq!(input_rejection_message(&honest), Some(BAD_PROOF));
        assert_eq!(verdict.1.load(Ordering::SeqCst), BAD_PROOFS_PER_ADDRESS + 1);
    }

    /// A proof that verified gives its unit of the budget back: valid passes are bounded by their
    /// tags, and must not use up what is there for the ones that fail.
    #[tokio::test]
    async fn a_verified_pass_does_not_spend_the_verification_budget() {
        let budget = VerifyBudget::default();
        let limits = StagingLimits {
            verify_per_round_per_minute: 2,
            verify_per_minute: 2,
            ..StagingLimits::default()
        };
        let now = Instant::now();
        for _ in 0..10 {
            budget.take(e3_id(), now, &limits).unwrap();
            budget.refund(e3_id(), now);
        }
        budget.take(e3_id(), now, &limits).unwrap();
        budget.take(e3_id(), now, &limits).unwrap();
        assert_eq!(budget.take(e3_id(), now, &limits), Err(ROUND_BUSY));
    }
}
