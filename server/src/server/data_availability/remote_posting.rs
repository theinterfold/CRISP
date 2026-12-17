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
//!    coordinates right after it, keyed by content hash, so a restart finds what was paid for.
//! 2. **Poll** the VectorX bridge for each post until its proof is ready.
//! 3. **Gate** the computation: a round is computed only once every accepted input is posted
//!    (`unposted_inputs`), so the server never tallies a ciphertext that Avail does not hold.
//! 4. **Read back** a posted input from Avail (`read_back_input`), which is how a replacement server
//!    or an audit recovers the bytes from the recorded coordinates alone.

use super::remote_tree::{input_root, LeafPreimage};
use super::*;
use crisp_remote_input::{RemoteInput, RemoteInputSource};
use std::collections::BTreeSet;
use tokio::time::Instant;

const LEAF_SCHEMA_VERSION: u32 = 1;
const POST_SCHEMA_VERSION: u32 = 1;
pub(super) const PASS_INTERVAL: Duration = Duration::from_secs(15);
/// A post is asked for its bridge proof no more often than this.
const PROOF_POLL_INTERVAL: Duration = Duration::from_secs(60);
const MAX_PROOF_POLLS_PER_PASS: usize = 16;
const MAX_UNPROVEN_PAGES: usize = 64;

/// The preimage of one accepted input's leaf, stored when the ingest sees it in a proven block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct LeafRecord {
    schema_version: u32,
    pub(super) ct_hash: [u8; 32],
    pub(super) commitment: [u8; 32],
    pub(super) slot: [u8; 20],
    pub(super) parent_index_plus_one: u64,
    /// Where the source resumes strictly after this input.
    cursor: String,
}

impl LeafRecord {
    pub(super) fn of(input: &RemoteInput) -> Self {
        Self {
            schema_version: LEAF_SCHEMA_VERSION,
            ct_hash: input.ciphertext_hash.0,
            commitment: input.commitment.0,
            slot: input.slot.into(),
            parent_index_plus_one: input.parent_index_plus_one,
            cursor: input.cursor.clone(),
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
        attempts: u32,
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
}

impl PostRecord {
    fn decode(bytes: &[u8]) -> anyhow::Result<Self> {
        decode_versioned(bytes, "Avail post", POST_SCHEMA_VERSION, |post: &Self| {
            post.schema_version
        })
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

/// One input of a round, with what proves it is on Avail.
#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct AvailabilityInput {
    pub index: u64,
    pub preimage: LeafPreimage,
    /// The leaf of the round's tree (`CRISPProgram.inputLeaf`).
    pub leaf: [u8; 32],
    /// Where the input was posted: `None` while it is not.
    pub publication: Option<PendingPublication>,
    /// The ABI-encoded bridge proof (`IAvailBridge.MerkleProofInput`) of the post: `None` until the
    /// bridge has produced it.
    pub bridge_proof: Option<Vec<u8>>,
}

/// The inputs of a round in tree order and the root they build.
#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct RoundAvailabilityInputs {
    pub input_root: U256,
    pub inputs: Vec<AvailabilityInput>,
}

/// The storage and the collaborators of the posting work.
pub(super) struct RemotePosting {
    leaves: Tree,
    posts: Tree,
    /// One Avail account each. Empty for the mock backend, which has nothing to post to.
    publishers: Vec<Arc<dyn DataAvailabilityPublisher>>,
    /// Reads a posted input back from Avail. `None` for the mock backend.
    reader: Option<Arc<dyn DataAvailabilityReader>>,
    tracked: Mutex<BTreeSet<U256>>,
    polled: Mutex<HashMap<[u8; 32], Instant>>,
}

impl RemotePosting {
    pub(super) fn new(
        db: &Db,
        publishers: Vec<Arc<dyn DataAvailabilityPublisher>>,
        reader: Option<Arc<dyn DataAvailabilityReader>>,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            leaves: db.open_tree("data-availability-remote-leaves")?,
            posts: db.open_tree("data-availability-remote-posts")?,
            publishers,
            reader,
            tracked: Mutex::default(),
            polled: Mutex::default(),
        })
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

    fn post(&self, hash: &[u8; 32]) -> anyhow::Result<Option<PostRecord>> {
        self.posts
            .get(hash)?
            .map(|bytes| PostRecord::decode(&bytes))
            .transpose()
    }

    fn save_post(&self, record: &PostRecord) -> anyhow::Result<()> {
        self.posts
            .insert(record.content_hash, serde_json::to_vec(record)?)?;
        self.posts.flush()?;
        Ok(())
    }
}

impl AvailabilityService {
    pub(super) fn remote_posting(&self) -> Option<&Arc<RemotePosting>> {
        self.remote_posting.as_ref()
    }

    /// Note that a round needs posting. Called by the ingest for every round that has not ended.
    pub fn track_remote_round(&self, e3_id: U256) {
        if let Some(remote) = self.remote_posting() {
            lock(&remote.tracked).insert(e3_id);
        }
    }

    /// The round ended: stop working for it and drop what was built for it.
    pub fn untrack_remote_round(&self, e3_id: U256) {
        if let Some(remote) = self.remote_posting() {
            lock(&remote.tracked).remove(&e3_id);
        }
    }

    /// Store what the remote chain committed for an input, once a proven block holds it. The
    /// records are the leaf preimages of the round: the posting reads the content hashes, and a finalizer
    /// rebuilds the round's tree from them.
    pub fn record_remote_leaf(&self, input: &RemoteInput) -> anyhow::Result<()> {
        let Some(remote) = self.remote_posting() else {
            return Ok(());
        };
        let key = leaf_key(input.e3_id, input.index);
        let record = serde_json::to_vec(&LeafRecord::of(input))?;
        // A proven input is final, so a record that exists is the same record.
        if remote.leaves.get(key)?.as_deref() != Some(record.as_slice()) {
            remote.leaves.insert(key, record)?;
            remote.leaves.flush()?;
        }
        Ok(())
    }

    pub(super) fn tracked_rounds(&self) -> Vec<U256> {
        self.remote_posting()
            .map(|remote| lock(&remote.tracked).iter().copied().collect())
            .unwrap_or_default()
    }

    // -- posting -----------------------------------------------------------------------------

    /// The content hashes of the inputs the remote chain accepted for a round, with the proven
    /// ones first and then the ones in blocks not proven yet. A dropped block only costs a post.
    async fn accepted_hashes(
        &self,
        remote: &RemotePosting,
        source: &dyn RemoteInputSource,
        e3_id: U256,
    ) -> anyhow::Result<Vec<B256>> {
        let records = remote.leaf_records(e3_id)?;
        let mut after = records.last().map(|record| record.cursor.clone());
        let mut hashes: Vec<B256> = records.iter().map(|r| B256::from(r.ct_hash)).collect();
        for _ in 0..MAX_UNPROVEN_PAGES {
            let page = match source.fetch_unproven_inputs(e3_id, after.as_deref()).await {
                Ok(page) => page,
                Err(error) => {
                    warn!("[e3_id={e3_id}] Could not read the unproven inputs: {error:#}");
                    break;
                }
            };
            hashes.extend(page.inputs.iter().map(|input| input.ciphertext_hash));
            if !page.more || page.scanned_to.is_none() {
                break;
            }
            after = page.scanned_to;
        }
        let mut seen = HashSet::new();
        hashes.retain(|hash| seen.insert(*hash));
        Ok(hashes)
    }

    /// Post the accepted inputs of one round that have no post yet, `pool size` at a time. Returns
    /// how many were posted.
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
        let mut work = Vec::new();
        for hash in self.accepted_hashes(&remote, source, e3_id).await? {
            let attempts = match remote.post(&hash.0)? {
                None => 0,
                Some(PostRecord {
                    state: PostState::Intent { attempts },
                    ..
                }) => attempts,
                Some(_) => continue,
            };
            // Without the bytes there is nothing to post. The ingest reports an accepted input
            // whose bytes this server lacks; another server's attestation made it.
            if self.remote_object(e3_id, hash)?.is_none() {
                continue;
            }
            // The input is accepted, so its bytes are needed whatever happens to the attestation.
            self.keep_remote_object(e3_id, hash)?;
            work.push((hash, attempts));
        }

        let mut posted = 0;
        for batch in work.chunks(remote.publishers.len()) {
            let mut tasks = JoinSet::new();
            for (signer, (hash, attempts)) in batch.iter().enumerate() {
                let record = PostRecord {
                    schema_version: POST_SCHEMA_VERSION,
                    content_hash: hash.0,
                    e3_id: e3_id.to_string(),
                    state: PostState::Intent {
                        attempts: attempts + 1,
                    },
                };
                // Recorded before the broadcast, so a restart that finds an intent knows the
                // call may have been made.
                remote.save_post(&record)?;
                let object = self
                    .remote_object(e3_id, *hash)?
                    .ok_or_else(|| anyhow::anyhow!("the staged object disappeared"))?;
                let publisher = Arc::clone(&remote.publishers[signer]);
                let hash = *hash;
                tasks.spawn(async move { (hash, publisher.publish(&object).await) });
            }
            while let Some(finished) = tasks.join_next().await {
                let (hash, result) = finished?;
                match result {
                    Ok(publication) if publication.content_hash == hash.0 => {
                        let mut record = remote
                            .post(&hash.0)?
                            .ok_or_else(|| anyhow::anyhow!("the post record disappeared"))?;
                        record.state = PostState::Posted { publication };
                        remote.save_post(&record)?;
                        posted += 1;
                        info!("[e3_id={e3_id}] Posted input ciphertext {hash} to Avail");
                    }
                    Ok(_) => warn!(
                        "[e3_id={e3_id}] Avail returned another content hash for {hash}; will retry"
                    ),
                    Err(error) => warn!(
                        "[e3_id={e3_id}] Could not post {hash} to Avail: {error:#}; will retry"
                    ),
                }
            }
        }
        Ok(posted)
    }

    /// Ask the bridge for the proof of every post that has none. Returns how many became ready.
    pub(super) async fn poll_proofs(&self) -> anyhow::Result<usize> {
        let Some(remote) = self.remote_posting().map(Arc::clone) else {
            return Ok(0);
        };
        let Some(bridge) = remote.publishers.first() else {
            return Ok(0);
        };
        let tracked: HashSet<String> = self
            .tracked_rounds()
            .into_iter()
            .map(|e3_id| e3_id.to_string())
            .collect();
        let mut ready = 0;
        let mut polls = 0;
        for entry in remote.posts.iter() {
            let record = PostRecord::decode(&entry?.1)?;
            let PostState::Posted { publication } = record.state.clone() else {
                continue;
            };
            if !tracked.contains(&record.e3_id) {
                continue;
            }
            {
                let mut polled = lock(&remote.polled);
                if polled
                    .get(&record.content_hash)
                    .is_some_and(|at| at.elapsed() < PROOF_POLL_INTERVAL)
                {
                    continue;
                }
                polled.insert(record.content_hash, Instant::now());
            }
            if polls == MAX_PROOF_POLLS_PER_PASS {
                break;
            }
            polls += 1;
            match bridge.proof(&publication).await {
                Ok(ProofStatus::Ready { abi_proof, .. }) => {
                    let mut record = record;
                    record.state = PostState::Proven {
                        publication,
                        abi_proof,
                    };
                    remote.save_post(&record)?;
                    ready += 1;
                }
                Ok(ProofStatus::Pending) => {}
                Err(error) => warn!(
                    "[e3_id={}] The bridge gave no proof for 0x{}: {error:#}",
                    record.e3_id,
                    hex::encode(record.content_hash)
                ),
            }
        }
        Ok(ready)
    }

    /// How many of a round's `num_inputs` accepted inputs are not yet posted to Avail. A round is
    /// computed only at zero: tallying a ciphertext that Avail does not hold would make the result
    /// unverifiable by anyone else. Zero for a backend that posts nothing (mock), and for a server
    /// that serves no remote program.
    pub fn unposted_inputs(&self, e3_id: U256, num_inputs: u64) -> anyhow::Result<u64> {
        let Some(posting) = self
            .remote_posting()
            .filter(|posting| posting.posts_to_avail())
        else {
            return Ok(0);
        };
        let mut posted = HashSet::new();
        for record in posting.leaf_records(e3_id)? {
            if matches!(
                posting.post(&record.ct_hash)?.map(|post| post.state),
                Some(PostState::Posted { .. } | PostState::Proven { .. })
            ) {
                posted.insert(record.ct_hash);
            }
        }
        // Inputs with equal ciphertexts share one post, so count by input, not by hash.
        let covered = posting
            .leaf_records(e3_id)?
            .iter()
            .filter(|record| posted.contains(&record.ct_hash))
            .count() as u64;
        Ok(num_inputs.saturating_sub(covered))
    }

    /// Everything an availability proof over a round is built from: each input's leaf preimage and
    /// Avail coordinates, in tree order, with its bridge proof once the bridge has produced it, and
    /// the root the leaves build. `None` while the round has no input, or while the index does not
    /// hold exactly `num_inputs` of them.
    // Consumed by the availability proof's input preparation, which is not in this change.
    #[allow(dead_code)]
    pub fn availability_inputs(
        &self,
        e3_id: U256,
        num_inputs: u64,
    ) -> anyhow::Result<Option<RoundAvailabilityInputs>> {
        let Some(posting) = self.remote_posting() else {
            return Ok(None);
        };
        let records = posting.leaf_records(e3_id)?;
        if num_inputs == 0 || records.len() as u64 != num_inputs {
            return Ok(None);
        }
        let mut inputs = Vec::with_capacity(records.len());
        for (index, record) in records.iter().enumerate() {
            let (publication, bridge_proof) = match posting.post(&record.ct_hash)?.map(|p| p.state)
            {
                Some(PostState::Posted { publication }) => (Some(publication), None),
                Some(PostState::Proven {
                    publication,
                    abi_proof,
                }) => (Some(publication), Some(abi_proof)),
                _ => (None, None),
            };
            let preimage = LeafPreimage {
                ct_hash: B256::from(record.ct_hash),
                commitment: B256::from(record.commitment),
                slot: Address::from(record.slot),
                parent_index_plus_one: record.parent_index_plus_one,
            };
            inputs.push(AvailabilityInput {
                index: index as u64,
                preimage,
                leaf: preimage.leaf(),
                publication,
                bridge_proof,
            });
        }
        let leaves: Vec<[u8; 32]> = inputs.iter().map(|input| input.leaf).collect();
        Ok(Some(RoundAvailabilityInputs {
            input_root: U256::from_be_bytes(input_root(&leaves)?),
            inputs,
        }))
    }

    /// Stage again the bytes of an accepted input from Avail, when this server lost them (a released
    /// or wiped staging store) but still holds the record of its post. The bytes are checked against
    /// the hash. Returns whether they were recovered.
    pub async fn recover_staged_input(
        &self,
        e3_id: U256,
        content_hash: B256,
    ) -> anyhow::Result<bool> {
        if self.remote_object(e3_id, content_hash)?.is_some() {
            return Ok(false);
        }
        let bytes = self.read_back_input(content_hash).await?;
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

    /// Posts to nowhere: counts what it was paid for, keeps the bodies so that they can be read
    /// back, and hands out the bridge proof (the content hash) once told to.
    #[derive(Default)]
    pub(in crate::server::data_availability) struct FakeAvail {
        pub(in crate::server::data_availability) paid: Mutex<Vec<[u8; 32]>>,
        bodies: Mutex<HashMap<Coordinates, Vec<u8>>>,
        pub(in crate::server::data_availability) fail_next: AtomicUsize,
        pub(in crate::server::data_availability) proofs_ready: Mutex<bool>,
    }

    #[async_trait]
    impl DataAvailabilityPublisher for FakeAvail {
        async fn publish(&self, bytes: &[u8]) -> anyhow::Result<PendingPublication> {
            if self
                .fail_next
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
            {
                anyhow::bail!("Avail is down");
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
                // The fake verifier of the finalizer tests accepts a proof that is the content hash.
                abi_proof: publication.content_hash.to_vec(),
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
            Some(PostState::Intent { attempts: 1 })
        ));

        // A new process over the same database.
        let second = posting_service(&db, &[&avail]);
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

    /// The bridge proof is fetched once the bridge has it, and only for rounds still tracked.
    #[tokio::test]
    async fn bridge_proofs_are_collected_for_tracked_rounds() {
        let db = temporary_db();
        let avail = Arc::new(FakeAvail::default());
        let service = posting_service(&db, &[&avail]);
        record(&service, 2);
        (0..2).for_each(|index| stage(&service, index));
        service.post_round(E3, &source(2, &[])).await.unwrap();

        assert_eq!(service.poll_proofs().await.unwrap(), 0, "round not tracked");
        service.track_remote_round(E3);
        assert_eq!(
            service.poll_proofs().await.unwrap(),
            0,
            "the bridge has no proof yet"
        );
        *lock(&avail.proofs_ready) = true;
        lock(&service.remote_posting().unwrap().polled).clear();
        assert_eq!(service.poll_proofs().await.unwrap(), 2);
        assert!(matches!(
            post_of(&service, 0),
            Some(PostState::Proven { .. })
        ));
    }

    /// The per-leaf bridge proofs stay durable and are served per round, in tree order, with the
    /// root the leaves build.
    #[tokio::test]
    async fn the_inputs_of_a_round_are_served_with_their_bridge_proofs() {
        let db = temporary_db();
        let avail = Arc::new(FakeAvail::default());
        let service = posting_service(&db, &[&avail]);
        record(&service, 3);
        (0..3).for_each(|index| stage(&service, index));
        service.track_remote_round(E3);
        service.post_round(E3, &source(3, &[])).await.unwrap();

        let posted = service.availability_inputs(E3, 3).unwrap().unwrap();
        assert!(posted
            .inputs
            .iter()
            .all(|i| i.publication.is_some() && i.bridge_proof.is_none()));

        *lock(&avail.proofs_ready) = true;
        service.poll_proofs().await.unwrap();
        // A restart keeps them.
        let restarted = posting_service(&db, &[&avail]);
        let proven = restarted.availability_inputs(E3, 3).unwrap().unwrap();
        assert_eq!(proven.inputs.len(), 3);
        for (index, input) in proven.inputs.iter().enumerate() {
            assert_eq!(input.index, index as u64);
            assert_eq!(input.preimage.ct_hash, keccak256(bytes_of(index as u64)));
            assert_eq!(
                input.bridge_proof.as_deref(),
                Some(input.preimage.ct_hash.as_slice())
            );
        }
        let leaves: Vec<_> = proven.inputs.iter().map(|i| i.leaf).collect();
        assert_eq!(
            proven.input_root,
            U256::from_be_bytes(input_root(&leaves).unwrap())
        );
        // The L1 count is the authority.
        assert!(restarted.availability_inputs(E3, 4).unwrap().is_none());
    }
}
