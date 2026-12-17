// SPDX-License-Identifier: LGPL-3.0-only

//! Avail posting of the accepted inputs of a remote round.
//!
//! Whatever makes the availability of an input binding, every accepted ciphertext has to be on
//! Avail first. This module does that work and knows nothing about how availability is enforced:
//!
//! 1. **Post** each accepted input's ciphertext to Avail, once, from a pool of signers. Only inputs
//!    the remote chain accepted are posted: the candidates are the `INPUT_COMMITTED` logs (proven
//!    blocks, then newer ones that a reorganization may still drop), so a ciphertext that was staged
//!    and never cast costs nothing. The intent is stored before the broadcast and the Avail
//!    coordinates right after it, keyed by content hash, so a restart finds what was paid for. A
//!    failed post backs off and stops at a cap with an alert, so an Avail outage cannot drain the
//!    signers, which also pay for the round's output.
//! 2. **Poll** the VectorX bridge for the proof of every post, from a durable index of the posts
//!    that still lack one, until each is `Proven`.
//! 3. **Gate** the computation: a round is computed only once every accepted input is posted
//!    (`unposted_inputs`), so the server never tallies a ciphertext that Avail does not hold. The
//!    gate raises an error alert once the time left no longer covers the proof lead and the compute
//!    margin, and can be released then (`AVAIL_GATE_RELEASE_AT_DEADLINE`).
//! 4. **Read back** a posted input from Avail (`read_back_input`), which is how a replacement server
//!    or an audit recovers the bytes from the recorded coordinates alone.

mod cover_inputs;

use super::*;
use crate::server::repo::InputSnapshot;
use crisp_remote_input::{RemoteInput, RemoteInputSource};
use std::collections::BTreeMap;
use tokio::time::Instant;
use tracing::error;

#[cfg(test)]
pub(super) use cover_inputs::tests as cover_inputs_tests;
pub(super) use cover_inputs::{
    avail_proof_of, AvailabilityInputs, CoordinatesPage, CoverLeaf, RangeCounts, MAX_COVER_RANGES,
};

#[cfg(test)]
pub(super) use cover_inputs::check_bridge_proof;

const LEAF_SCHEMA_VERSION: u32 = 1;
const POST_SCHEMA_VERSION: u32 = 1;
pub(super) const PASS_INTERVAL: Duration = Duration::from_secs(15);
/// A post is asked for its bridge proof no more often than this.
const PROOF_POLL_INTERVAL: Duration = Duration::from_secs(60);
const MAX_PROOF_POLLS_PER_PASS: usize = 16;
/// A post that has no bridge proof after this long is no longer asked for one.
const PROOF_GIVE_UP_SECONDS: u64 = 14 * 24 * 3_600;
const MAX_UNPROVEN_PAGES: usize = 64;
/// Batches of posts (one input per signer each) that one round gets per pass, so that a large round
/// does not hold the signers while the others wait.
const BATCHES_PER_ROUND_PASS: usize = 4;
/// A failed post waits `POST_RETRY_BASE_SECONDS * 2^(attempts - 1)`, at most `POST_RETRY_MAX_SECONDS`.
/// This is the whole policy for a failure before the extrinsic was submitted (an unreachable
/// endpoint, a refusal, an unfunded signer): it costs no fee, so it never reaches the cap.
const POST_RETRY_BASE_SECONDS: u64 = 30;
const POST_RETRY_MAX_SECONDS: u64 = 1_800;
/// From this many attempts that may have been paid (a failure at or after the submission, or a
/// process that stopped during the call) a post is retried only every `POST_CAPPED_RETRY_SECONDS`,
/// and once after each process start, with an error alert on every pass: each of those attempts can
/// cost an Avail fee whether or not it succeeds.
const POST_ATTEMPT_CAP: u32 = 8;
const POST_CAPPED_RETRY_SECONDS: u64 = 6 * 3_600;
/// How long a recovery read from Avail may take.
pub(super) const RECOVERY_TIMEOUT: Duration = Duration::from_secs(20);

/// The preimage of one accepted input's leaf: stored when the ingest sees the input in a proven
/// block, or derived from the ingested round when the input predates this record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct LeafRecord {
    schema_version: u32,
    pub(super) ct_hash: [u8; 32],
    pub(super) commitment: [u8; 32],
    pub(super) slot: [u8; 20],
    pub(super) parent_index_plus_one: u64,
}

impl LeafRecord {
    pub(super) fn of(input: &RemoteInput) -> Self {
        Self {
            schema_version: LEAF_SCHEMA_VERSION,
            ct_hash: input.ciphertext_hash.0,
            commitment: input.commitment.0,
            slot: input.slot.into(),
            parent_index_plus_one: input.parent_index_plus_one,
        }
    }
}

fn leaf_key(e3_id: U256, index: u64) -> [u8; 40] {
    let mut key = [0u8; 40];
    key[..32].copy_from_slice(&e3_id.to_be_bytes::<32>());
    key[32..].copy_from_slice(&index.to_be_bytes());
    key
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum PostState {
    /// Recorded before the broadcast. A record that stays here across a restart may or may not
    /// have been paid for: the call can have reached Avail before the process stopped.
    Intent {
        /// Every attempt, for the backoff.
        attempts: u32,
        /// The attempts that may have cost a fee: counted when the call starts, and taken back when
        /// it fails before the submission. A process that stops during the call leaves it counted.
        #[serde(default)]
        paid_attempts: u32,
        /// Wall-clock seconds of the end of the last attempt (its start, until it ends).
        #[serde(default)]
        last_attempt: u64,
    },
    Posted {
        publication: PendingPublication,
    },
    Proven {
        publication: PendingPublication,
        abi_proof: Vec<u8>,
    },
}

/// What this service did for one ciphertext. Keyed by content hash alone: Avail holds the bytes
/// for every round that casts them.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct PostRecord {
    schema_version: u32,
    content_hash: [u8; 32],
    e3_id: String,
    state: PostState,
    /// Wall-clock seconds of the last change of `state`.
    #[serde(default)]
    updated_at: u64,
    /// The bridge gave no proof for `PROOF_GIVE_UP_SECONDS`: the post is not asked again, also
    /// after a restart.
    #[serde(default)]
    gave_up: bool,
    /// Further inclusions of the same bytes in Avail, each with its bridge proof: any of them
    /// proves the ciphertext available, so `availability_inputs` takes per leaf the one that keeps
    /// the round's distinct VectorX ranges fewest.
    #[serde(default)]
    alternates: Vec<Alternate>,
    /// Re-posts for consolidation that were started, and when the last one was: recorded before
    /// the broadcast, so a failed or interrupted one is not paid again at once.
    #[serde(default)]
    repost_attempts: u32,
    #[serde(default)]
    repost_last: u64,
}

/// A second inclusion of an object (`PostRecord::alternates`).
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Alternate {
    publication: PendingPublication,
    /// `None` while the bridge has no proof yet; the poll fills it in.
    abi_proof: Option<Vec<u8>>,
    /// Wall-clock seconds of the post, for the give-up of a proof that never comes.
    posted_at: u64,
}

impl PostRecord {
    fn decode(bytes: &[u8]) -> anyhow::Result<Self> {
        decode_versioned(bytes, "Avail post", POST_SCHEMA_VERSION, |post: &Self| {
            post.schema_version
        })
    }

    /// Whether the bridge still owes a proof for this record: of its first inclusion, or of a re-post.
    fn awaits_proof(&self) -> bool {
        (matches!(self.state, PostState::Posted { .. }) && !self.gave_up)
            || self
                .alternates
                .iter()
                .any(|alternate| alternate.abi_proof.is_none())
    }

    fn is_posted(&self) -> bool {
        matches!(
            self.state,
            PostState::Posted { .. } | PostState::Proven { .. }
        )
    }
}

fn decode_leaf(bytes: &[u8]) -> anyhow::Result<LeafRecord> {
    decode_versioned(
        bytes,
        "input leaf",
        LEAF_SCHEMA_VERSION,
        |leaf: &LeafRecord| leaf.schema_version,
    )
}

/// How long to wait after `attempts` failed attempts before the next one.
fn retry_delay_seconds(attempts: u32) -> u64 {
    POST_RETRY_BASE_SECONDS
        .saturating_mul(1u64 << attempts.saturating_sub(1).min(20))
        .min(POST_RETRY_MAX_SECONDS)
}

/// Whether a failed `publish` may have cost a fee: it failed at or after the submission, in the
/// finality wait or the check of the finalized block. A failure to connect, to submit or to sign
/// costs nothing. The publisher reports the stage only in its error text (`e3-data-availability`'s
/// `AvailPublisher`: "while waiting for Avail finality", "expired before finalization", "while
/// checking the finalized Avail transaction", "failed in finalized block"), so a stage it does not
/// name counts as before the submission.
fn may_have_been_paid(error: &anyhow::Error) -> bool {
    let text = format!("{error:#}").to_lowercase();
    text.contains("finaliz") || text.contains("finality")
}

/// When the compute gate gives up waiting for posts.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct GatePolicy {
    /// Release the hold once the time left no longer covers the proof lead and `margin_seconds`
    /// (`AVAIL_GATE_RELEASE_AT_DEADLINE`). Off, the hold lasts until the round is over.
    pub(super) release_at_deadline: bool,
    /// Time the computation needs after the posts, on top of the proof lead
    /// (`AVAIL_GATE_COMPUTE_MARGIN_SECONDS`).
    pub(super) margin_seconds: u64,
    /// `AVAIL_PROOF_LEAD_SECONDS`.
    pub(super) proof_lead_seconds: u64,
}

/// What `assess_gate` found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateState {
    /// Every accepted input is posted.
    Open,
    /// Posts are missing, and there is time for them.
    Waiting,
    /// Posts are missing and the time left no longer covers the lead and the margin.
    Late,
    /// Late, and the policy lets the round compute anyway.
    Released,
}

/// The storage and the collaborators of the posting work.
pub(super) struct RemotePosting {
    leaves: Tree,
    posts: Tree,
    /// The content hashes of the posts that have no bridge proof yet, with their round. The poll
    /// reads this index, so its cost does not grow with the posts of finished rounds.
    awaiting_proof: Tree,
    /// One Avail account each. Empty for the mock backend, which has nothing to post to.
    publishers: Vec<Arc<dyn DataAvailabilityPublisher>>,
    /// Reads a posted input back from Avail. `None` for the mock backend.
    reader: Option<Arc<dyn DataAvailabilityReader>>,
    gate: GatePolicy,
    /// The rounds to post for, with the input deadline of each: the earliest is served first.
    tracked: Mutex<BTreeMap<U256, u64>>,
    /// Where the ingest's proven read of each round stands: every proven log before it is a leaf
    /// record, so the scan of newer blocks starts there.
    proven_scan: Mutex<HashMap<U256, String>>,
    released: Mutex<HashSet<U256>>,
    /// Capped posts already tried since this process started: each gets one attempt per start, so a
    /// restart after the operator fixed the cause is a remedy.
    capped_tried: Mutex<HashSet<[u8; 32]>>,
    polled: Mutex<HashMap<[u8; 32], Instant>>,
}

impl RemotePosting {
    pub(super) fn new(
        db: &Db,
        publishers: Vec<Arc<dyn DataAvailabilityPublisher>>,
        reader: Option<Arc<dyn DataAvailabilityReader>>,
    ) -> anyhow::Result<Self> {
        let posting = Self {
            leaves: db.open_tree("data-availability-remote-leaves")?,
            posts: db.open_tree("data-availability-remote-posts")?,
            awaiting_proof: db.open_tree("data-availability-remote-awaiting-proof")?,
            publishers,
            reader,
            gate: GatePolicy::default(),
            tracked: Mutex::default(),
            proven_scan: Mutex::default(),
            released: Mutex::default(),
            capped_tried: Mutex::default(),
            polled: Mutex::default(),
        };
        posting.rebuild_awaiting_proof()?;
        Ok(posting)
    }

    pub(super) fn with_gate(mut self, gate: GatePolicy) -> Self {
        self.gate = gate;
        self
    }

    /// Whether this backend posts to Avail at all.
    pub(super) fn posts_to_avail(&self) -> bool {
        !self.publishers.is_empty()
    }

    pub(super) fn leaf_records(&self, e3_id: U256) -> anyhow::Result<Vec<LeafRecord>> {
        self.leaves
            .scan_prefix(e3_id.to_be_bytes::<32>())
            .map(|entry| decode_leaf(&entry?.1))
            .collect()
    }

    fn leaf_count(&self, e3_id: U256) -> anyhow::Result<usize> {
        let mut count = 0;
        for key in self.leaves.scan_prefix(e3_id.to_be_bytes::<32>()).keys() {
            key?;
            count += 1;
        }
        Ok(count)
    }

    fn post(&self, hash: &[u8; 32]) -> anyhow::Result<Option<PostRecord>> {
        self.posts
            .get(hash)?
            .map(|bytes| PostRecord::decode(&bytes))
            .transpose()
    }

    /// Write a post and keep the proof index in step with it.
    fn save_post(&self, record: &PostRecord) -> anyhow::Result<()> {
        self.posts
            .insert(record.content_hash, serde_json::to_vec(record)?)?;
        if record.awaits_proof() {
            self.awaiting_proof
                .insert(record.content_hash, record.e3_id.as_bytes())?;
        } else {
            self.awaiting_proof.remove(record.content_hash)?;
            lock(&self.polled).remove(&record.content_hash);
        }
        self.posts.flush()?;
        self.awaiting_proof.flush()?;
        Ok(())
    }

    /// Note the end of a failed attempt: the backoff counts from here, not from the start of the
    /// call, which a finality wait can outlast. A failure before the submission cost nothing, so it
    /// is not counted toward the cap.
    fn stamp_failure(&self, hash: &[u8; 32], may_have_been_paid: bool) {
        let result = self.post(hash).and_then(|held| {
            let Some(mut record) = held else {
                return Ok(());
            };
            if let PostState::Intent {
                paid_attempts,
                last_attempt,
                ..
            } = &mut record.state
            {
                *last_attempt = wall_clock_seconds();
                if !may_have_been_paid {
                    *paid_attempts = paid_attempts.saturating_sub(1);
                }
                self.save_post(&record)?;
            }
            Ok(())
        });
        if let Err(error) = result {
            warn!("Could not record a failed Avail post: {error:#}");
        }
    }

    /// Index the posts without a proof. Run at startup, so that the index covers whatever an older
    /// process left, whatever it was doing when it stopped.
    fn rebuild_awaiting_proof(&self) -> anyhow::Result<()> {
        for entry in self.posts.iter() {
            let record = PostRecord::decode(&entry?.1)?;
            if record.awaits_proof() {
                self.awaiting_proof
                    .insert(record.content_hash, record.e3_id.as_bytes())?;
            }
        }
        self.awaiting_proof.flush()?;
        Ok(())
    }
}

impl AvailabilityService {
    pub(super) fn remote_posting(&self) -> Option<&Arc<RemotePosting>> {
        self.remote_posting.as_ref()
    }

    /// Note that a round needs posting, with the end of its input window. Called by the ingest for
    /// every round that has not ended; the earlier deadline is served first.
    pub fn track_remote_round(&self, e3_id: U256, input_deadline: u64) {
        if let Some(remote) = self.remote_posting() {
            lock(&remote.tracked).insert(e3_id, input_deadline);
        }
    }

    /// Whether this instance posts inputs to Avail (a remote program on a backend that is Avail).
    pub fn posts_inputs_to_avail(&self) -> bool {
        self.remote_posting()
            .is_some_and(|posting| posting.posts_to_avail())
    }

    pub fn is_remote_round_tracked(&self, e3_id: U256) -> bool {
        self.remote_posting()
            .is_some_and(|remote| lock(&remote.tracked).contains_key(&e3_id))
    }

    /// The round ended: stop posting for it. Posts that still lack a bridge proof keep being polled.
    pub fn untrack_remote_round(&self, e3_id: U256) {
        if let Some(remote) = self.remote_posting() {
            lock(&remote.tracked).remove(&e3_id);
            lock(&remote.proven_scan).remove(&e3_id);
            lock(&remote.released).remove(&e3_id);
        }
    }

    /// Store what the remote chain committed for an input, once a proven block holds it. The
    /// records are the leaf preimages of the round: the posting reads the content hashes, and a
    /// proof over the round can read the rest. A proven input is final, so a record that exists is
    /// the same record.
    pub fn record_remote_leaf(&self, input: &RemoteInput) -> anyhow::Result<()> {
        let Some(remote) = self.remote_posting() else {
            return Ok(());
        };
        let key = leaf_key(input.e3_id, input.index);
        if !remote.leaves.contains_key(key)? {
            remote
                .leaves
                .insert(key, serde_json::to_vec(&LeafRecord::of(input))?)?;
            remote.leaves.flush()?;
        }
        Ok(())
    }

    /// Note how far the ingest's proven read of a round reached: every proven input before
    /// `scanned_to` has a leaf record, so the scan of newer blocks can start there.
    pub fn note_proven_scan(&self, e3_id: U256, scanned_to: &str) {
        if let Some(remote) = self.remote_posting() {
            lock(&remote.proven_scan).insert(e3_id, scanned_to.to_owned());
        }
    }

    /// Whether the leaf records of a round are fewer than the `ingested` inputs the index holds.
    /// That is the case for a round that was ingested before the records existed: the ingest does
    /// not read an input again once it has stored it.
    pub fn leaves_lag(&self, e3_id: U256, ingested: usize) -> anyhow::Result<bool> {
        let Some(remote) = self
            .remote_posting()
            .filter(|remote| remote.posts_to_avail())
        else {
            return Ok(false);
        };
        Ok(remote.leaf_count(e3_id)? < ingested)
    }

    /// Record the leaf of every input of an ingested round that has none yet.
    pub fn backfill_remote_leaves(
        &self,
        e3_id: U256,
        snapshot: &InputSnapshot,
    ) -> anyhow::Result<usize> {
        let Some(remote) = self.remote_posting() else {
            return Ok(0);
        };
        let mut added = 0;
        for (position, (ciphertext, index)) in snapshot.ciphertexts.iter().enumerate() {
            let key = leaf_key(e3_id, *index);
            if remote.leaves.contains_key(key)? {
                continue;
            }
            let record = LeafRecord {
                schema_version: LEAF_SCHEMA_VERSION,
                ct_hash: keccak256(ciphertext).0,
                commitment: snapshot.commitments[position],
                slot: snapshot.slots[position],
                parent_index_plus_one: snapshot.parents[position],
            };
            remote.leaves.insert(key, serde_json::to_vec(&record)?)?;
            added += 1;
        }
        remote.leaves.flush()?;
        Ok(added)
    }

    /// The tracked rounds, the earliest input deadline first.
    pub(super) fn tracked_rounds(&self) -> Vec<U256> {
        let Some(remote) = self.remote_posting() else {
            return Vec::new();
        };
        let mut rounds: Vec<(u64, U256)> = lock(&remote.tracked)
            .iter()
            .map(|(e3_id, deadline)| (*deadline, *e3_id))
            .collect();
        rounds.sort();
        rounds.into_iter().map(|(_, e3_id)| e3_id).collect()
    }

    // -- posting -----------------------------------------------------------------------------

    /// The content hashes of the inputs the remote chain accepted for a round: the proven ones
    /// (true) and then the ones in newer blocks (false) that a reorganization can still drop. A
    /// dropped block only costs a post.
    async fn accepted_hashes(
        &self,
        remote: &RemotePosting,
        source: &dyn RemoteInputSource,
        e3_id: U256,
    ) -> anyhow::Result<Vec<(B256, bool)>> {
        let mut hashes: Vec<(B256, bool)> = remote
            .leaf_records(e3_id)?
            .iter()
            .map(|record| (B256::from(record.ct_hash), true))
            .collect();
        // Without the ingest's position there is nothing to start a scan from but the first block of
        // the contract, which would read every round's logs.
        let mut after = lock(&remote.proven_scan).get(&e3_id).cloned();
        for _ in 0..MAX_UNPROVEN_PAGES {
            let Some(from) = after.clone() else {
                break;
            };
            let page = match source.fetch_unproven_inputs(e3_id, Some(&from)).await {
                Ok(page) => page,
                Err(error) => {
                    warn!("[e3_id={e3_id}] Could not read the unproven inputs: {error:#}");
                    break;
                }
            };
            hashes.extend(
                page.inputs
                    .iter()
                    .map(|input| (input.ciphertext_hash, false)),
            );
            if !page.more || page.scanned_to.is_none() {
                break;
            }
            after = page.scanned_to;
        }
        let mut seen = HashSet::new();
        hashes.retain(|(hash, _)| seen.insert(*hash));
        Ok(hashes)
    }

    /// Post the accepted inputs of one round that have no post yet, `pool size` at a time and at
    /// most `BATCHES_PER_ROUND_PASS` batches. Returns how many were posted.
    pub(super) async fn post_round(
        &self,
        e3_id: U256,
        source: &dyn RemoteInputSource,
    ) -> anyhow::Result<usize> {
        let Some(remote) = self.remote_posting().map(Arc::clone) else {
            return Ok(0);
        };
        if remote.publishers.is_empty() {
            return Ok(0);
        }
        let now = wall_clock_seconds();
        let budget = remote.publishers.len() * BATCHES_PER_ROUND_PASS;
        let mut work = Vec::new();
        let mut capped = 0usize;
        for (hash, proven) in self.accepted_hashes(&remote, source, e3_id).await? {
            if work.len() == budget {
                break;
            }
            let (attempts, paid_attempts) = match remote.post(&hash.0)? {
                None => (0, 0),
                Some(PostRecord {
                    state:
                        PostState::Intent {
                            attempts,
                            paid_attempts,
                            last_attempt,
                        },
                    ..
                }) => {
                    if paid_attempts >= POST_ATTEMPT_CAP {
                        capped += 1;
                        // One attempt per process start, then one every few hours.
                        let tried = lock(&remote.capped_tried).contains(&hash.0);
                        if tried && now < last_attempt.saturating_add(POST_CAPPED_RETRY_SECONDS) {
                            continue;
                        }
                    } else if now < last_attempt.saturating_add(retry_delay_seconds(attempts)) {
                        continue;
                    }
                    (attempts, paid_attempts)
                }
                Some(_) => continue,
            };
            // Without the bytes there is nothing to post. The ingest reports an accepted input
            // whose bytes this server lacks; another server's attestation made it.
            if !self.has_remote_object(e3_id, hash)? {
                continue;
            }
            // A proven input is accepted for good, so its bytes are needed whatever happens to the
            // attestation. One in a block that may be dropped is not pinned.
            if proven {
                self.keep_remote_object(e3_id, hash)?;
            }
            work.push((hash, attempts, paid_attempts));
        }
        if capped > 0 {
            error!(
                "[e3_id={e3_id}] {capped} accepted input(s) failed to post to Avail {POST_ATTEMPT_CAP} \
                 times after the submission; each is retried once per process start and every {} \
                 hours. Check the Avail endpoint, the signer balances and AVAIL_APP_ID; the round \
                 cannot compute until they are posted",
                POST_CAPPED_RETRY_SECONDS / 3_600
            );
            crate::server::alerts::raise(
                crate::server::alerts::Severity::Critical,
                "avail_post_capped",
                Some(&e3_id.to_string()),
                &format!(
                    "{capped} accepted input(s) failed to post to Avail {POST_ATTEMPT_CAP} times"
                ),
            );
        }

        let mut posted = 0;
        let mut failure: Option<anyhow::Error> = None;
        for batch in work.chunks(remote.publishers.len()) {
            let mut tasks = JoinSet::new();
            for (signer, (hash, attempts, paid_attempts)) in batch.iter().enumerate() {
                let prepared = (|| {
                    // Recorded before the broadcast, so a restart that finds an intent knows the
                    // call may have been made.
                    remote.save_post(&PostRecord {
                        schema_version: POST_SCHEMA_VERSION,
                        content_hash: hash.0,
                        e3_id: e3_id.to_string(),
                        state: PostState::Intent {
                            attempts: attempts + 1,
                            paid_attempts: paid_attempts + 1,
                            last_attempt: now,
                        },
                        updated_at: now,
                        gave_up: false,
                        alternates: Vec::new(),
                        repost_attempts: 0,
                        repost_last: 0,
                    })?;
                    if *paid_attempts >= POST_ATTEMPT_CAP {
                        lock(&remote.capped_tried).insert(hash.0);
                    }
                    self.remote_object(e3_id, *hash)?
                        .ok_or_else(|| anyhow::anyhow!("the staged object disappeared"))
                })();
                match prepared {
                    Ok(object) => {
                        let publisher = Arc::clone(&remote.publishers[signer]);
                        let hash = *hash;
                        tasks.spawn(async move { (hash, publisher.publish(&object).await) });
                    }
                    Err(error) => {
                        failure.get_or_insert(error);
                        break;
                    }
                }
            }
            // Every paid call is settled before this returns: dropping the set would abort a
            // publish that is already on its way to Avail.
            while let Some(finished) = tasks.join_next().await {
                let (hash, result) = match finished {
                    Ok(finished) => finished,
                    Err(error) => {
                        failure.get_or_insert(error.into());
                        continue;
                    }
                };
                match result {
                    Ok(publication) if publication.content_hash == hash.0 => {
                        let saved = remote
                            .post(&hash.0)
                            .and_then(|held| {
                                held.ok_or_else(|| anyhow::anyhow!("the post record disappeared"))
                            })
                            .and_then(|mut record| {
                                record.state = PostState::Posted { publication };
                                record.updated_at = wall_clock_seconds();
                                remote.save_post(&record)
                            });
                        match saved {
                            Ok(()) => {
                                posted += 1;
                                info!("[e3_id={e3_id}] Posted input ciphertext {hash} to Avail");
                            }
                            Err(error) => {
                                failure.get_or_insert(error);
                            }
                        }
                    }
                    Ok(_) => {
                        warn!("[e3_id={e3_id}] Avail returned another content hash for {hash}; will retry");
                        remote.stamp_failure(&hash.0, true);
                    }
                    Err(error) => {
                        let paid = may_have_been_paid(&error);
                        warn!(
                            "[e3_id={e3_id}] Could not post {hash} to Avail{}: {error:#}; will retry",
                            if paid { " after the submission" } else { "" }
                        );
                        remote.stamp_failure(&hash.0, paid);
                    }
                }
            }
            if failure.is_some() {
                break;
            }
        }
        match failure {
            Some(error) => Err(error),
            None => Ok(posted),
        }
    }

    /// Ask the bridge for the proof of every post that has none, whatever became of its round: guest
    /// proofs need all of them. Returns how many became ready.
    pub(super) async fn poll_proofs(&self) -> anyhow::Result<usize> {
        let Some(remote) = self.remote_posting().map(Arc::clone) else {
            return Ok(0);
        };
        let Some(bridge) = remote.publishers.first() else {
            return Ok(0);
        };
        let now = wall_clock_seconds();
        let mut ready = 0;
        let mut polls = 0;
        for entry in remote.awaiting_proof.iter() {
            let (hash, _) = entry?;
            let Ok(hash) = <[u8; 32]>::try_from(hash.as_ref()) else {
                continue;
            };
            let Some(record) = remote.post(&hash)? else {
                remote.awaiting_proof.remove(hash)?;
                continue;
            };
            if !record.awaits_proof() {
                remote.awaiting_proof.remove(hash)?;
                continue;
            }
            let mut record = record;
            // The first inclusion is not asked again after the give-up; a re-post has its own.
            if matches!(record.state, PostState::Posted { .. })
                && !record.gave_up
                && record.updated_at != 0
                && now > record.updated_at.saturating_add(PROOF_GIVE_UP_SECONDS)
            {
                warn!(
                    "[e3_id={}] Giving up on the bridge proof of 0x{}: none in {} days",
                    record.e3_id,
                    hex::encode(hash),
                    PROOF_GIVE_UP_SECONDS / 86_400
                );
                record.gave_up = true;
            }
            record.alternates.retain(|alternate| {
                alternate.abi_proof.is_some()
                    || now <= alternate.posted_at.saturating_add(PROOF_GIVE_UP_SECONDS)
            });
            if !record.awaits_proof() {
                remote.save_post(&record)?;
                continue;
            }
            if lock(&remote.polled)
                .get(&hash)
                .is_some_and(|at| at.elapsed() < PROOF_POLL_INTERVAL)
            {
                continue;
            }
            // The cap comes before the stamp: a post that is not asked is not marked as asked.
            if polls == MAX_PROOF_POLLS_PER_PASS {
                break;
            }
            polls += 1;
            lock(&remote.polled).insert(hash, Instant::now());
            if let PostState::Posted { publication } = record.state.clone() {
                if !record.gave_up {
                    match bridge.proof(&publication).await {
                        Ok(ProofStatus::Ready { abi_proof, .. }) => {
                            // A proof that fails the check the guest would run stays unfetched
                            // (the post stays `Posted`), so the next poll asks again.
                            match self
                                .checked_bridge_proof(&abi_proof, &record.content_hash)
                                .await
                            {
                                Ok(()) => {
                                    record.state = PostState::Proven {
                                        publication,
                                        abi_proof,
                                    };
                                    record.updated_at = now;
                                    ready += 1;
                                }
                                Err(error) => warn!(
                                    "[e3_id={}] The bridge proof of 0x{} is refused: {error:#}",
                                    record.e3_id,
                                    hex::encode(record.content_hash)
                                ),
                            }
                        }
                        Ok(ProofStatus::Pending) => {}
                        Err(error) => warn!(
                            "[e3_id={}] The bridge gave no proof for 0x{}: {error:#}",
                            record.e3_id,
                            hex::encode(record.content_hash)
                        ),
                    }
                }
            }
            for alternate in record
                .alternates
                .iter_mut()
                .filter(|alternate| alternate.abi_proof.is_none())
            {
                match bridge.proof(&alternate.publication).await {
                    Ok(ProofStatus::Ready { abi_proof, .. }) => {
                        match self
                            .checked_bridge_proof(&abi_proof, &record.content_hash)
                            .await
                        {
                            Ok(()) => {
                                alternate.abi_proof = Some(abi_proof);
                                ready += 1;
                            }
                            Err(error) => warn!(
                                "[e3_id={}] The bridge proof of a re-post of 0x{} is refused: {error:#}",
                                record.e3_id,
                                hex::encode(record.content_hash)
                            ),
                        }
                    }
                    Ok(ProofStatus::Pending) => {}
                    Err(error) => warn!(
                        "[e3_id={}] The bridge gave no proof for a re-post of 0x{}: {error:#}",
                        record.e3_id,
                        hex::encode(record.content_hash)
                    ),
                }
            }
            remote.save_post(&record)?;
        }
        Ok(ready)
    }

    /// The check a bridge proof passes before it is stored: the guest's own path check, and, when
    /// this server serves a cover, that VectorX holds the commitment the path leads to for the
    /// range the proof names. A proof the bridge answered before VectorX committed the range, or a
    /// wrong one, is refused here and asked for again later, instead of being stored for good and
    /// halting the round's cover.
    async fn checked_bridge_proof(
        &self,
        abi_proof: &[u8],
        ct_hash: &[u8; 32],
    ) -> anyhow::Result<()> {
        let (range_hash, commitment) = cover_inputs::check_bridge_proof(abi_proof, ct_hash)?;
        let Some(cover) = &self.cover else {
            return Ok(());
        };
        let held = cover.chain_commitment(range_hash).await?;
        anyhow::ensure!(
            held == commitment && held != [0; 32],
            "VectorX does not hold the commitment the proof leads to for its range (it holds 0x{})",
            hex::encode(held)
        );
        Ok(())
    }

    // -- the gate ----------------------------------------------------------------------------

    /// How many of a round's `num_inputs` accepted inputs are not yet posted to Avail. A round is
    /// computed only at zero (or once the gate is released): tallying a ciphertext that Avail does
    /// not hold would make the result unverifiable by anyone else. Zero for a backend that posts
    /// nothing (mock), and for a server that serves no remote program.
    pub fn unposted_inputs(&self, e3_id: U256, num_inputs: u64) -> anyhow::Result<u64> {
        let Some(posting) = self
            .remote_posting()
            .filter(|posting| posting.posts_to_avail())
        else {
            return Ok(0);
        };
        // Count by input, not by hash: inputs with equal ciphertexts share one post.
        let mut covered = 0u64;
        for entry in posting.leaves.scan_prefix(e3_id.to_be_bytes::<32>()) {
            let record = decode_leaf(&entry?.1)?;
            if posting
                .post(&record.ct_hash)?
                .is_some_and(|post| post.is_posted())
            {
                covered += 1;
            }
        }
        Ok(num_inputs.saturating_sub(covered))
    }

    /// Where the inputs of a round sit on Avail (`GET /availability/coordinates/{e3}`).
    pub fn leaf_coordinates(
        &self,
        e3_id: U256,
        from: u64,
        limit: usize,
    ) -> anyhow::Result<Option<CoordinatesPage>> {
        self.remote_posting()
            .map(|posting| posting.coordinates(e3_id, from, limit))
            .transpose()
    }

    /// Whether the gate let a round compute without every post (`AVAIL_GATE_RELEASE_AT_DEADLINE`).
    pub fn gate_released(&self, e3_id: U256) -> bool {
        self.remote_posting()
            .is_some_and(|posting| lock(&posting.released).contains(&e3_id))
    }

    /// Judge the hold on a round from the time left to its compute deadline. Once that time no
    /// longer covers the proof lead and the compute margin, a missing post loses the round (the
    /// output is refused inside the lead), so raise an error on every call from then on and, if the
    /// policy says so, release the hold.
    pub fn assess_gate(&self, e3_id: U256, unposted: u64, seconds_left: u64) -> GateState {
        let Some(posting) = self.remote_posting() else {
            return GateState::Open;
        };
        if unposted == 0 {
            return GateState::Open;
        }
        if lock(&posting.released).contains(&e3_id) {
            return GateState::Released;
        }
        let needed = posting
            .gate
            .proof_lead_seconds
            .saturating_add(posting.gate.margin_seconds);
        if seconds_left > needed {
            return GateState::Waiting;
        }
        error!(
            "[e3_id={e3_id}] {unposted} accepted input(s) are not on Avail, and {seconds_left} s remain \
             to the compute deadline; the proof lead and compute margin need {needed} s. The round is \
             lost unless the posts land now (check the Avail endpoint, AVAIL_APP_ID and the signer \
             balances)"
        );
        crate::server::alerts::raise(
            crate::server::alerts::Severity::Page,
            "posting_gate_late",
            Some(&e3_id.to_string()),
            &format!("{unposted} accepted input(s) are not on Avail and {seconds_left} s remain to the compute deadline (needed {needed} s)"),
        );
        if posting.gate.release_at_deadline {
            warn!("[e3_id={e3_id}] Releasing the computation without every post (AVAIL_GATE_RELEASE_AT_DEADLINE)");
            lock(&posting.released).insert(e3_id);
            return GateState::Released;
        }
        GateState::Late
    }

    /// Stage again the bytes of an accepted input from Avail, when this server lost them (a released
    /// or wiped staging store) but still holds the record of its post. The bytes are checked against
    /// the hash. Returns whether they were recovered.
    pub async fn recover_staged_input(
        &self,
        e3_id: U256,
        content_hash: B256,
    ) -> anyhow::Result<bool> {
        if self.has_remote_object(e3_id, content_hash)? {
            return Ok(false);
        }
        // Without a recorded post of this server there is nothing to recover from.
        let posted = self
            .remote_posting()
            .map(|posting| posting.post(&content_hash.0))
            .transpose()?
            .flatten()
            .is_some_and(|post| post.is_posted());
        if !posted {
            return Ok(false);
        }
        let bytes = tokio::time::timeout(RECOVERY_TIMEOUT, self.read_back_input(content_hash))
            .await
            .map_err(|_| anyhow::anyhow!("Avail did not answer within {RECOVERY_TIMEOUT:?}"))??;
        // The remote chain accepted this input, so its bytes no longer depend on an attestation.
        self.admit_remote_object(e3_id, content_hash, &bytes, u64::MAX)?;
        Ok(true)
    }

    /// Read a posted input back from Avail with only what this server recorded about its post: the
    /// content hash, the Avail block and the extrinsic. The bytes are checked against the hash.
    pub async fn read_back_input(&self, content_hash: B256) -> anyhow::Result<Vec<u8>> {
        let posting = self
            .remote_posting()
            .ok_or_else(|| anyhow::anyhow!("this server does not serve a remote program"))?;
        let reader = posting
            .reader
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this backend does not post to Avail"))?;
        let publication = match posting.post(&content_hash.0)?.map(|post| post.state) {
            Some(PostState::Posted { publication } | PostState::Proven { publication, .. }) => {
                publication
            }
            _ => anyhow::bail!("input {content_hash} has no recorded Avail post"),
        };
        reader
            .retrieve(DataReference {
                content_hash: content_hash.0,
                block_number: publication.block_number,
                // The reader finds the call by its hash inside the block.
                leaf_index: 0,
            })
            .await
    }

    /// Posting and bridge polling. Posting waits for Avail finality, so it has a loop of its own.
    /// Rounds are served in order of their input deadline, a bounded amount each, so a large round
    /// does not starve the others.
    pub(super) async fn run_remote_posting(&self) {
        let Some(source) = self.remote_source() else {
            return;
        };
        loop {
            for e3_id in self.tracked_rounds() {
                if let Err(error) = self.post_round(e3_id, source.as_ref()).await {
                    warn!("[e3_id={e3_id}] Posting inputs failed: {error:#}");
                }
            }
            if let Err(error) = self.poll_proofs().await {
                warn!("Polling the bridge failed: {error:#}");
            }
            tokio::time::sleep(PASS_INTERVAL).await;
        }
    }

    /// Whether the staging store holds bytes for an input, without copying them.
    pub(super) fn has_remote_object(
        &self,
        e3_id: U256,
        content_hash: B256,
    ) -> anyhow::Result<bool> {
        Ok(self
            .remote_objects
            .contains_key(remote_input::staging_key(e3_id, content_hash))?)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::tests::{default_relay, temporary_db, test_service_on};
    use super::*;
    use alloy::primitives::keccak256;
    use async_trait::async_trait;
    use crisp_remote_input::{CensusRootPage, InputPage};
    use std::sync::atomic::{AtomicUsize, Ordering};

    pub(in crate::server::data_availability) const E3: U256 = U256::from_limbs([7, 0, 0, 0]);

    pub(in crate::server::data_availability) fn bytes_of(index: u64) -> Vec<u8> {
        format!("ciphertext-{index}").into_bytes()
    }

    pub(in crate::server::data_availability) fn input(index: u64) -> RemoteInput {
        RemoteInput {
            e3_id: E3,
            index,
            slot: Address::repeat_byte((index % 250) as u8 + 1),
            commitment: B256::repeat_byte((index % 250) as u8 + 1),
            ciphertext_hash: keccak256(bytes_of(index)),
            parent_index_plus_one: index % 3,
            cursor: format!("{index}-0-0"),
        }
    }

    /// Avail block and content hash.
    type Coordinates = (u32, [u8; 32]);

    /// What a test of the cover reads of a post.
    pub(in crate::server::data_availability) enum Standing {
        Proven,
        Posted,
        Other,
    }

    pub(in crate::server::data_availability) fn standing(
        service: &AvailabilityService,
        ct_hash: [u8; 32],
    ) -> (Standing, bool) {
        let posting = service.remote_posting().unwrap();
        let record = posting.post(&ct_hash).unwrap().unwrap();
        let standing = match record.state {
            PostState::Proven { .. } => Standing::Proven,
            PostState::Posted { .. } => Standing::Posted,
            _ => Standing::Other,
        };
        (
            standing,
            posting.awaiting_proof.contains_key(ct_hash).unwrap(),
        )
    }

    /// Let the next poll ask about every post again.
    pub(in crate::server::data_availability) fn forget_polls(service: &AvailabilityService) {
        lock(&service.remote_posting().unwrap().polled).clear();
    }

    /// Posts to nowhere: counts what it was paid for, keeps the bodies so that they can be read
    /// back, and hands out the bridge proof (the content hash) once told to.
    #[derive(Default)]
    pub(in crate::server::data_availability) struct FakeAvail {
        pub(in crate::server::data_availability) paid: Mutex<Vec<[u8; 32]>>,
        bodies: Mutex<HashMap<Coordinates, Vec<u8>>>,
        pub(in crate::server::data_availability) fail_next: AtomicUsize,
        /// Fail as the real publisher does when the finality wait times out: after the submission.
        pub(in crate::server::data_availability) fail_after_submission:
            std::sync::atomic::AtomicBool,
        pub(in crate::server::data_availability) proofs_ready: Mutex<bool>,
    }

    #[async_trait]
    impl DataAvailabilityPublisher for FakeAvail {
        async fn publish(&self, bytes: &[u8]) -> anyhow::Result<PendingPublication> {
            // A compare-and-swap loop: `fetch_update` is stable on the pinned toolchain but
            // deprecated for `try_update`, which is not.
            let failing = loop {
                let left = self.fail_next.load(Ordering::SeqCst);
                if left == 0 {
                    break false;
                }
                if self
                    .fail_next
                    .compare_exchange(left, left - 1, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
                {
                    break true;
                }
            };
            if failing {
                if self.fail_after_submission.load(Ordering::SeqCst) {
                    anyhow::bail!("timed out while waiting for Avail finality");
                }
                anyhow::bail!("timed out while connecting to Avail");
            }
            let hash = keccak256(bytes).0;
            let mut paid = lock(&self.paid);
            paid.push(hash);
            let block = paid.len() as u32;
            lock(&self.bodies).insert((block, hash), bytes.to_vec());
            Ok(PendingPublication {
                content_hash: hash,
                block_hash: "0x01".to_owned(),
                block_number: block,
                extrinsic_index: 0,
            })
        }

        async fn proof(&self, publication: &PendingPublication) -> anyhow::Result<ProofStatus> {
            if !*lock(&self.proofs_ready) {
                return Ok(ProofStatus::Pending);
            }
            Ok(ProofStatus::Ready {
                reference: DataReference {
                    content_hash: publication.content_hash,
                    block_number: publication.block_number,
                    leaf_index: 0,
                },
                // A proof the native check accepts (an empty path), for the tests that read it back.
                abi_proof: super::cover_inputs::tests::valid_abi_proof(
                    publication.content_hash,
                    keccak256(publication.content_hash).0,
                ),
            })
        }
    }

    #[async_trait]
    impl DataAvailabilityReader for FakeAvail {
        async fn retrieve(&self, reference: DataReference) -> anyhow::Result<Vec<u8>> {
            let bytes = lock(&self.bodies)
                .get(&(reference.block_number, reference.content_hash))
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("the block holds no such object"))?;
            e3_data_availability::verify_retrieved_bytes(reference, bytes)
        }
    }

    pub(in crate::server::data_availability) struct FakeSource {
        pub(in crate::server::data_availability) proven: Vec<RemoteInput>,
        pub(in crate::server::data_availability) unproven: Vec<RemoteInput>,
    }

    #[async_trait]
    impl RemoteInputSource for FakeSource {
        async fn fetch_inputs(&self, _: U256, _: Option<&str>) -> eyre::Result<InputPage> {
            Ok(InputPage {
                inputs: self.proven.clone(),
                ..InputPage::default()
            })
        }
        async fn fetch_unproven_inputs(&self, _: U256, _: Option<&str>) -> eyre::Result<InputPage> {
            Ok(InputPage {
                inputs: self.unproven.clone(),
                ..InputPage::default()
            })
        }
        async fn census_roots(
            &self,
            _: U256,
            _: Option<&str>,
            _: bool,
        ) -> eyre::Result<CensusRootPage> {
            Ok(CensusRootPage::default())
        }
        async fn latest_timestamp(&self) -> eyre::Result<u64> {
            Ok(0)
        }
    }

    pub(in crate::server::data_availability) fn source(
        proven: u64,
        unproven: &[u64],
    ) -> FakeSource {
        FakeSource {
            proven: (0..proven).map(input).collect(),
            unproven: unproven.iter().copied().map(input).collect(),
        }
    }

    pub(in crate::server::data_availability) fn stage(service: &AvailabilityService, index: u64) {
        let bytes = bytes_of(index);
        service
            .admit_remote_object(E3, keccak256(&bytes), &bytes, 1_000)
            .unwrap();
    }

    pub(in crate::server::data_availability) fn record(service: &AvailabilityService, count: u64) {
        for index in 0..count {
            service.record_remote_leaf(&input(index)).unwrap();
        }
    }

    /// A service that posts through `signers` and reads back through the first of them.
    pub(in crate::server::data_availability) fn posting_service(
        db: &Db,
        signers: &[&Arc<FakeAvail>],
    ) -> AvailabilityService {
        let posting = RemotePosting::new(
            db,
            signers
                .iter()
                .map(|signer| Arc::clone(signer) as Arc<dyn DataAvailabilityPublisher>)
                .collect(),
            Some(Arc::clone(signers[0]) as Arc<dyn DataAvailabilityReader>),
        )
        .unwrap();
        let mut service = test_service_on(db, 1 << 24, default_relay());
        service.remote_posting = Some(Arc::new(posting));
        service
    }

    fn post_of(service: &AvailabilityService, index: u64) -> Option<PostState> {
        service
            .remote_posting()
            .unwrap()
            .post(&keccak256(bytes_of(index)).0)
            .unwrap()
            .map(|post| post.state)
    }

    /// Make the last attempt of an intent as old as `seconds`.
    fn set_intent_age(service: &AvailabilityService, index: u64, seconds: u64) {
        let posting = service.remote_posting().unwrap();
        let mut record = posting
            .post(&keccak256(bytes_of(index)).0)
            .unwrap()
            .unwrap();
        let PostState::Intent { last_attempt, .. } = &mut record.state else {
            panic!("not an intent");
        };
        *last_attempt = wall_clock_seconds().saturating_sub(seconds);
        posting.save_post(&record).unwrap();
    }

    fn age_intent(service: &AvailabilityService, index: u64) {
        set_intent_age(service, index, 3_600);
    }

    /// A post that was paid for and recorded is not paid again after a restart; one that failed
    /// before it was recorded is retried by the new process, and paid once.
    #[tokio::test]
    async fn a_restart_in_the_middle_of_publication_pays_once() {
        let db = temporary_db();
        let avail = Arc::new(FakeAvail::default());
        avail.fail_next.store(1, Ordering::SeqCst);
        let first = posting_service(&db, &[&avail]);
        record(&first, 3);
        (0..3).for_each(|index| stage(&first, index));
        let source = source(3, &[]);

        // Input 0 fails at Avail; inputs 1 and 2 are posted.
        first.post_round(E3, &source).await.unwrap();
        assert_eq!(lock(&avail.paid).len(), 2);
        assert!(matches!(
            post_of(&first, 0),
            Some(PostState::Intent { attempts: 1, .. })
        ));

        // A new process over the same database, once the retry delay has passed.
        let second = posting_service(&db, &[&avail]);
        age_intent(&second, 0);
        second.post_round(E3, &source).await.unwrap();
        second.post_round(E3, &source).await.unwrap();

        let paid = lock(&avail.paid).clone();
        assert_eq!(paid.len(), 3, "each ciphertext is paid for once: {paid:?}");
        assert_eq!(paid.iter().collect::<HashSet<_>>().len(), 3);
    }

    /// Only inputs the remote chain accepted are posted: a ciphertext that was staged and never
    /// cast costs nothing, and an accepted input in a block that is not proven yet is posted.
    #[tokio::test]
    async fn only_accepted_leaves_are_posted() {
        let db = temporary_db();
        let avail = Arc::new(FakeAvail::default());
        let service = posting_service(&db, &[&avail]);
        // Inputs 0 and 1 are proven, 2 is accepted in an unproven block, 3 and 4 are only staged.
        record(&service, 2);
        service.note_proven_scan(E3, "1-0-0");
        (0..5).for_each(|index| stage(&service, index));

        service.post_round(E3, &source(2, &[2])).await.unwrap();

        let paid: HashSet<_> = lock(&avail.paid).iter().copied().collect();
        let accepted: HashSet<_> = (0..3).map(|i| keccak256(bytes_of(i)).0).collect();
        assert_eq!(paid, accepted);
    }

    /// An accepted input whose bytes this server lacks is skipped, not an error: another server's
    /// attestation made it.
    #[tokio::test]
    async fn an_accepted_input_without_staged_bytes_is_left_alone() {
        let db = temporary_db();
        let avail = Arc::new(FakeAvail::default());
        let service = posting_service(&db, &[&avail]);
        record(&service, 2);
        stage(&service, 0);

        service.post_round(E3, &source(2, &[])).await.unwrap();

        assert_eq!(lock(&avail.paid).len(), 1);
    }

    #[tokio::test]
    async fn a_pool_posts_in_parallel_with_every_signer() {
        let db = temporary_db();
        let (one, two) = (
            Arc::new(FakeAvail::default()),
            Arc::new(FakeAvail::default()),
        );
        let service = posting_service(&db, &[&one, &two]);
        record(&service, 4);
        (0..4).for_each(|index| stage(&service, index));

        service.post_round(E3, &source(4, &[])).await.unwrap();

        assert_eq!(lock(&one.paid).len(), 2);
        assert_eq!(lock(&two.paid).len(), 2);
    }

    /// The computation is held while any accepted input is unposted, whatever else is ready.
    #[tokio::test]
    async fn the_computation_waits_until_every_accepted_input_is_posted() {
        let db = temporary_db();
        let avail = Arc::new(FakeAvail::default());
        let service = posting_service(&db, &[&avail]);
        record(&service, 3);
        // Input 2's bytes are not staged here: it cannot be posted.
        (0..2).for_each(|index| stage(&service, index));
        assert_eq!(service.unposted_inputs(E3, 3).unwrap(), 3);

        service.post_round(E3, &source(3, &[])).await.unwrap();
        assert_eq!(service.unposted_inputs(E3, 3).unwrap(), 1);
        // The L1 count is the authority: inputs the index has not seen are unposted too.
        assert_eq!(service.unposted_inputs(E3, 4).unwrap(), 2);

        stage(&service, 2);
        service.post_round(E3, &source(3, &[])).await.unwrap();
        assert_eq!(service.unposted_inputs(E3, 3).unwrap(), 0);
    }

    /// The mock backend posts nothing, so it holds nothing back.
    #[tokio::test]
    async fn the_mock_backend_has_no_post_to_wait_for() {
        let db = temporary_db();
        let posting = RemotePosting::new(&db, Vec::new(), None).unwrap();
        let mut service = test_service_on(&db, 1 << 24, default_relay());
        service.remote_posting = Some(Arc::new(posting));
        record(&service, 3);

        assert_eq!(service.unposted_inputs(E3, 3).unwrap(), 0);
    }

    /// A posted input is recovered from Avail with the recorded coordinates alone, and a hash that
    /// was never posted has none to recover from.
    #[tokio::test]
    async fn a_posted_input_is_read_back_from_its_recorded_coordinates() {
        let db = temporary_db();
        let avail = Arc::new(FakeAvail::default());
        let service = posting_service(&db, &[&avail]);
        record(&service, 2);
        stage(&service, 0);
        service.post_round(E3, &source(2, &[])).await.unwrap();

        let bytes = service
            .read_back_input(keccak256(bytes_of(0)))
            .await
            .unwrap();
        assert_eq!(bytes, bytes_of(0));
        assert!(service
            .read_back_input(keccak256(bytes_of(1)))
            .await
            .is_err());

        // After a restart, with the staged copy released, only Avail holds the bytes.
        service.release_remote_objects(E3).unwrap();
        let restarted = posting_service(&db, &[&avail]);
        assert_eq!(
            restarted
                .read_back_input(keccak256(bytes_of(0)))
                .await
                .unwrap(),
            bytes_of(0)
        );
    }

    /// Every post reaches `Proven`, whatever became of its round or its process: the poll reads the
    /// durable index of posts without a proof, not the rounds being tracked.
    #[tokio::test]
    async fn every_post_reaches_a_bridge_proof_even_after_its_round_ended_and_a_restart() {
        let db = temporary_db();
        let avail = Arc::new(FakeAvail::default());
        let service = posting_service(&db, &[&avail]);
        record(&service, 2);
        (0..2).for_each(|index| stage(&service, index));
        service.track_remote_round(E3, 0);
        service.post_round(E3, &source(2, &[])).await.unwrap();
        assert_eq!(service.poll_proofs().await.unwrap(), 0, "no proof yet");

        service.untrack_remote_round(E3);
        let restarted = posting_service(&db, &[&avail]);
        *lock(&avail.proofs_ready) = true;
        lock(&restarted.remote_posting().unwrap().polled).clear();
        assert_eq!(restarted.poll_proofs().await.unwrap(), 2);
        // The proof itself is durable: a later process reads the same bytes.
        let later = posting_service(&db, &[&avail]);
        for index in 0..2 {
            let Some(PostState::Proven { abi_proof, .. }) = post_of(&later, index) else {
                panic!("input {index} has no stored proof");
            };
            let hash = keccak256(bytes_of(index)).0;
            assert_eq!(
                abi_proof,
                super::cover_inputs::tests::valid_abi_proof(hash, keccak256(hash).0)
            );
        }
        // Nothing is asked for twice.
        assert_eq!(restarted.remote_posting().unwrap().awaiting_proof.len(), 0);
    }

    /// A post the cap skipped is not marked as asked, so it is asked on the next pass.
    #[tokio::test]
    async fn posts_beyond_the_poll_cap_are_asked_on_the_next_pass() {
        let db = temporary_db();
        let avail = Arc::new(FakeAvail::default());
        let service = posting_service(&db, &[&avail]);
        let count = MAX_PROOF_POLLS_PER_PASS as u64 + 4;
        record(&service, count);
        (0..count).for_each(|index| stage(&service, index));
        // One pass posts at most a few batches; keep going until every input is posted.
        for _ in 0..count {
            service.post_round(E3, &source(count, &[])).await.unwrap();
        }
        *lock(&avail.proofs_ready) = true;

        assert_eq!(
            service.poll_proofs().await.unwrap(),
            MAX_PROOF_POLLS_PER_PASS
        );
        assert_eq!(service.poll_proofs().await.unwrap(), 4);
    }

    fn intent_of(service: &AvailabilityService, index: u64) -> (u32, u32) {
        match post_of(service, index) {
            Some(PostState::Intent {
                attempts,
                paid_attempts,
                ..
            }) => (attempts, paid_attempts),
            other => panic!("not an intent: {other:?}"),
        }
    }

    /// A failed post waits before the next attempt, so an outage does not repay every input on every
    /// pass. Failures before the submission cost nothing: they back off to half an hour and never
    /// park the post.
    #[tokio::test]
    async fn a_failure_before_the_submission_backs_off_but_never_caps() {
        let db = temporary_db();
        let avail = Arc::new(FakeAvail::default());
        avail.fail_next.store(1_000, Ordering::SeqCst);
        let service = posting_service(&db, &[&avail]);
        record(&service, 1);
        stage(&service, 0);
        let source = source(1, &[]);

        service.post_round(E3, &source).await.unwrap();
        service.post_round(E3, &source).await.unwrap();
        service.post_round(E3, &source).await.unwrap();
        assert_eq!(
            avail.fail_next.load(Ordering::SeqCst),
            999,
            "one attempt, not three"
        );
        assert_eq!(intent_of(&service, 0), (1, 0));

        // Far past the cap in attempts, the delay is still at most half an hour.
        for _ in 0..POST_ATTEMPT_CAP + 4 {
            set_intent_age(&service, 0, POST_RETRY_MAX_SECONDS + 1);
            service.post_round(E3, &source).await.unwrap();
        }
        let (attempts, paid) = intent_of(&service, 0);
        assert_eq!(attempts, POST_ATTEMPT_CAP + 5);
        assert_eq!(paid, 0);

        // The outage ends: the next due attempt posts it.
        avail.fail_next.store(0, Ordering::SeqCst);
        set_intent_age(&service, 0, POST_RETRY_MAX_SECONDS + 1);
        service.post_round(E3, &source).await.unwrap();
        assert!(matches!(
            post_of(&service, 0),
            Some(PostState::Posted { .. })
        ));
    }

    /// Failures at or after the submission may have cost a fee. At the cap the post waits hours, and
    /// each process start gives it one attempt: a restart after the cause was fixed is a remedy.
    #[tokio::test]
    async fn failures_after_the_submission_cap_and_a_restart_retries_once() {
        let db = temporary_db();
        let avail = Arc::new(FakeAvail::default());
        avail.fail_after_submission.store(true, Ordering::SeqCst);
        avail.fail_next.store(1_000, Ordering::SeqCst);
        let service = posting_service(&db, &[&avail]);
        record(&service, 1);
        stage(&service, 0);
        let source = source(1, &[]);

        service.post_round(E3, &source).await.unwrap();
        for _ in 1..POST_ATTEMPT_CAP {
            set_intent_age(&service, 0, POST_RETRY_MAX_SECONDS + 1);
            service.post_round(E3, &source).await.unwrap();
        }
        assert_eq!(intent_of(&service, 0).1, POST_ATTEMPT_CAP);

        // Capped: this process still gets one attempt at once, and then waits hours.
        let before = avail.fail_next.load(Ordering::SeqCst);
        set_intent_age(&service, 0, 60);
        service.post_round(E3, &source).await.unwrap();
        assert_eq!(avail.fail_next.load(Ordering::SeqCst), before - 1);
        set_intent_age(&service, 0, 3_600);
        service.post_round(E3, &source).await.unwrap();
        assert_eq!(avail.fail_next.load(Ordering::SeqCst), before - 1, "parked");
        set_intent_age(&service, 0, POST_CAPPED_RETRY_SECONDS + 1);
        service.post_round(E3, &source).await.unwrap();
        assert_eq!(avail.fail_next.load(Ordering::SeqCst), before - 2);

        // A restart gives it one attempt at once, with the cause fixed here.
        let restarted = posting_service(&db, &[&avail]);
        avail.fail_next.store(0, Ordering::SeqCst);
        restarted.post_round(E3, &source).await.unwrap();
        assert!(matches!(
            post_of(&restarted, 0),
            Some(PostState::Posted { .. })
        ));
    }

    /// The stage of a failure is read from the publisher's error text.
    #[test]
    fn only_failures_at_or_after_the_submission_may_have_been_paid() {
        for text in [
            "timed out while waiting for Avail finality",
            "Avail transaction expired before finalization",
            "timed out while checking the finalized Avail transaction",
            "Avail submit_data transaction failed in finalized block",
        ] {
            assert!(may_have_been_paid(&anyhow::anyhow!(text)), "{text}");
        }
        for text in [
            "timed out while connecting to Avail",
            "timed out while submitting data to Avail",
            "RPC error: insufficient balance",
        ] {
            assert!(!may_have_been_paid(&anyhow::anyhow!(text)), "{text}");
        }
    }

    /// Every post that could not get its bridge proof for two weeks is not asked again, also after a
    /// restart.
    #[tokio::test]
    async fn a_post_without_a_proof_for_two_weeks_is_given_up_for_good() {
        let db = temporary_db();
        let avail = Arc::new(FakeAvail::default());
        let service = posting_service(&db, &[&avail]);
        record(&service, 1);
        stage(&service, 0);
        service.post_round(E3, &source(1, &[])).await.unwrap();
        let posting = service.remote_posting().unwrap();
        let mut post = posting.post(&keccak256(bytes_of(0)).0).unwrap().unwrap();
        post.updated_at = wall_clock_seconds() - PROOF_GIVE_UP_SECONDS - 1;
        posting.save_post(&post).unwrap();
        *lock(&avail.proofs_ready) = true;

        assert_eq!(service.poll_proofs().await.unwrap(), 0);
        let restarted = posting_service(&db, &[&avail]);
        assert_eq!(restarted.remote_posting().unwrap().awaiting_proof.len(), 0);
        assert_eq!(restarted.poll_proofs().await.unwrap(), 0);
    }

    /// A round whose gate was released raises no further lateness alert.
    #[test]
    fn a_released_gate_stays_released_without_new_alerts() {
        let db = temporary_db();
        let mut service = test_service_on(&db, 1 << 20, default_relay());
        service.remote_posting = Some(Arc::new(
            RemotePosting::new(&db, Vec::new(), None)
                .unwrap()
                .with_gate(GatePolicy {
                    release_at_deadline: true,
                    margin_seconds: 0,
                    proof_lead_seconds: 100,
                }),
        ));
        assert_eq!(service.assess_gate(E3, 1, 50), GateState::Released);
        assert_eq!(service.assess_gate(E3, 1, 40), GateState::Released);
    }

    /// Recovery has nothing to do for an input this server never posted.
    #[tokio::test]
    async fn recovery_is_silent_for_an_input_without_a_post() {
        let db = temporary_db();
        let avail = Arc::new(FakeAvail::default());
        let service = posting_service(&db, &[&avail]);
        assert!(!service
            .recover_staged_input(E3, keccak256(bytes_of(9)))
            .await
            .unwrap());
    }

    /// Without the ingest's position the scan of newer blocks does not start: it would read the
    /// whole contract. Only inputs the ingest recorded are posted.
    #[tokio::test]
    async fn the_unproven_scan_starts_from_the_ingests_position() {
        let db = temporary_db();
        let avail = Arc::new(FakeAvail::default());
        let service = posting_service(&db, &[&avail]);
        (0..3).for_each(|index| stage(&service, index));
        record(&service, 1);

        service.post_round(E3, &source(1, &[1, 2])).await.unwrap();
        assert_eq!(lock(&avail.paid).len(), 1);

        service.note_proven_scan(E3, "1-0-0");
        service.post_round(E3, &source(1, &[1, 2])).await.unwrap();
        assert_eq!(lock(&avail.paid).len(), 3);
    }

    /// Bytes of an input in a block that may be dropped are not pinned until the round ends; those
    /// of a proven input are.
    #[tokio::test]
    async fn only_proven_inputs_pin_their_staged_bytes() {
        let db = temporary_db();
        let avail = Arc::new(FakeAvail::default());
        let service = posting_service(&db, &[&avail]);
        record(&service, 1);
        service.note_proven_scan(E3, "1-0-0");
        (0..2).for_each(|index| stage(&service, index));

        service.post_round(E3, &source(1, &[1])).await.unwrap();

        let expiry = |index: u64| {
            service
                .staging_expiry
                .get(remote_input::staging_key(E3, keccak256(bytes_of(index))))
                .unwrap()
                .and_then(|held| remote_input::expiry_of(&held))
        };
        assert_eq!(expiry(0), Some(u64::MAX));
        assert_eq!(expiry(1), Some(1_000));
    }

    /// A round the ingest stored before the leaf records existed gets them from what it stored, so
    /// the gate counts its inputs; records that exist are left alone.
    #[tokio::test]
    async fn leaves_of_a_round_ingested_before_the_records_are_backfilled() {
        let db = temporary_db();
        let avail = Arc::new(FakeAvail::default());
        let service = posting_service(&db, &[&avail]);
        let snapshot = InputSnapshot {
            ciphertexts: (0..3).map(|i| (bytes_of(i), i)).collect(),
            commitments: (0..3).map(|i| input(i).commitment.0).collect(),
            slots: (0..3).map(|i| input(i).slot.into()).collect(),
            parents: (0..3).map(|i| input(i).parent_index_plus_one).collect(),
            usable: vec![true; 3],
        };
        // The ingest recorded only the input that arrived after the upgrade.
        service.record_remote_leaf(&input(2)).unwrap();
        (0..3).for_each(|index| stage(&service, index));

        assert!(service.leaves_lag(E3, 3).unwrap());
        assert_eq!(service.backfill_remote_leaves(E3, &snapshot).unwrap(), 2);
        assert!(!service.leaves_lag(E3, 3).unwrap());
        // The records are the ones the ingest would have written.
        let recorded = service.remote_posting().unwrap().leaf_records(E3).unwrap();
        let expected: Vec<_> = (0..3).map(|i| LeafRecord::of(&input(i))).collect();
        assert_eq!(recorded, expected);

        // The gate counts them: every input of the round is posted, none is held for lack of a record.
        assert_eq!(service.unposted_inputs(E3, 3).unwrap(), 3);
        service.post_round(E3, &source(0, &[])).await.unwrap();
        assert_eq!(service.unposted_inputs(E3, 3).unwrap(), 0);
    }

    /// Late is judged from the time left against the proof lead plus the compute margin: it alerts
    /// and holds, or releases when the policy says so.
    #[test]
    fn the_gate_is_late_when_the_time_left_no_longer_covers_the_lead_and_margin() {
        let db = temporary_db();
        let gated = |release| {
            let mut service = test_service_on(&db, 1 << 20, default_relay());
            service.remote_posting = Some(Arc::new(
                RemotePosting::new(&db, Vec::new(), None)
                    .unwrap()
                    .with_gate(GatePolicy {
                        release_at_deadline: release,
                        margin_seconds: 100,
                        proof_lead_seconds: 1_000,
                    }),
            ));
            service
        };
        let holding = gated(false);
        assert_eq!(holding.assess_gate(E3, 0, 0), GateState::Open);
        assert_eq!(holding.assess_gate(E3, 2, 1_101), GateState::Waiting);
        assert_eq!(holding.assess_gate(E3, 2, 1_100), GateState::Late);
        assert!(!holding.gate_released(E3));

        let releasing = gated(true);
        assert_eq!(releasing.assess_gate(E3, 2, 1_101), GateState::Waiting);
        assert!(!releasing.gate_released(E3));
        assert_eq!(releasing.assess_gate(E3, 2, 50), GateState::Released);
        assert!(releasing.gate_released(E3));
    }

    /// The round with the earliest input deadline is served first.
    #[test]
    fn rounds_are_served_by_input_deadline() {
        let db = temporary_db();
        let service = posting_service(&db, &[&Arc::new(FakeAvail::default())]);
        service.track_remote_round(U256::from(1), 300);
        service.track_remote_round(U256::from(2), 100);
        service.track_remote_round(U256::from(3), 200);
        assert_eq!(
            service.tracked_rounds(),
            [U256::from(2), U256::from(3), U256::from(1)]
        );
    }
}
