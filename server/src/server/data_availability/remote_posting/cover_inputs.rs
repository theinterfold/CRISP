// SPDX-License-Identifier: LGPL-3.0-only

//! What the availability cover is built from: the leaf preimage and the bridge proof of every
//! input of a round, and how many VectorX ranges those proofs name.
//!
//! The cover (guest B) needs a proof for **every** leaf, and L1 accepts at most
//! [`MAX_COVER_RANGES`] distinct ranges, so which proof a leaf uses matters when an object has
//! several (`PostRecord::alternates`): the choice keeps the distinct count lowest.

use super::*;
use alloy::sol_types::SolValue;
use e3_data_availability::AvailMerkleProofInput;

/// `AvailCover.MAX_RANGES`: the most ranges one cover may name.
pub(in crate::server::data_availability) const MAX_COVER_RANGES: usize = 1024;
/// One VectorX range spans at most this many Avail blocks (the bridge commits 2,048 blocks per
/// tree but proves ranges of up to 384), so posts in the same bucket are projected to share one.
const BLOCKS_PER_RANGE: u32 = 384;

/// One leaf of the cover's input, in the order of the round's inputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoverLeaf {
    pub index: u64,
    pub ct_hash: [u8; 32],
    pub commitment: [u8; 32],
    pub slot: [u8; 20],
    pub parent_plus_one: u64,
    /// `abi.encode(IAvailBridge.MerkleProofInput)`, as the bridge API's answer was stored.
    pub abi_proof: Vec<u8>,
}

/// The cover's inputs for a round, or what is still missing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AvailabilityInputs {
    /// A leaf for every index of the round, in index order.
    Ready(Vec<CoverLeaf>),
    /// Inputs without a leaf record or without a bridge proof yet.
    NotReady { missing: Vec<u64> },
}

/// How many VectorX ranges a round's proofs name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RangeCounts {
    /// Distinct `rangeHash` over the proofs the cover would use now.
    pub distinct: usize,
    /// `distinct`, plus one range per 384-block bucket of Avail blocks holding posts that still
    /// wait for their proof.
    pub projected: usize,
}

/// One bridge proof of an object and the range it is under.
#[derive(Clone)]
struct ProofOption {
    range_hash: [u8; 32],
    abi_proof: Vec<u8>,
}

/// The leaves of a round as far as the records go.
struct Collected {
    leaves: Vec<(u64, LeafRecord)>,
    missing: Vec<u64>,
    /// The proofs of each object that has any, by content hash.
    options: HashMap<[u8; 32], Vec<ProofOption>>,
    /// The Avail blocks of the posts that have no proof yet.
    unproven_blocks: HashSet<u32>,
}

/// The range a stored bridge proof is under, refusing one that is not for `ct_hash`.
fn range_of(abi_proof: &[u8], ct_hash: &[u8; 32]) -> anyhow::Result<[u8; 32]> {
    let proof = AvailMerkleProofInput::abi_decode(abi_proof)
        .map_err(|error| anyhow::anyhow!("a stored bridge proof does not decode: {error}"))?;
    anyhow::ensure!(
        proof.leaf.0 == *ct_hash,
        "a stored bridge proof is for another object than its post"
    );
    Ok(proof.rangeHash.0)
}

/// The proof the guest checks, and the range it names, from a stored bridge proof for `ct_hash`.
pub(in crate::server::data_availability) fn avail_proof_of(
    abi_proof: &[u8],
    ct_hash: &[u8; 32],
) -> anyhow::Result<(avail_cover::AvailProof, [u8; 32])> {
    let proof = AvailMerkleProofInput::abi_decode(abi_proof)
        .map_err(|error| anyhow::anyhow!("a bridge proof does not decode: {error}"))?;
    anyhow::ensure!(
        proof.leaf.0 == *ct_hash,
        "a bridge proof is for another object than its post"
    );
    let index = |value: U256| {
        u64::try_from(value)
            .map_err(|_| anyhow::anyhow!("a bridge proof index does not fit in 64 bits"))
    };
    Ok((
        avail_cover::AvailProof {
            blob_root: proof.blobRoot.0,
            bridge_root: proof.bridgeRoot.0,
            leaf_index: index(proof.leafIndex)?,
            leaf_proof: proof.leafProof.iter().map(|word| word.0).collect(),
            data_root_index: index(proof.dataRootIndex)?,
            data_root_proof: proof.dataRootProof.iter().map(|word| word.0).collect(),
        },
        proof.rangeHash.0,
    ))
}

/// Run the guest's own check of a bridge proof natively (`avail-cover`), so that a proof it would
/// refuse is never stored as `Proven`: the cover would otherwise halt on it for good.
///
/// Returns the range hash the proof names and the data-root commitment its path leads to. Whether
/// VectorX holds that commitment for that range is a separate question (L1 asks it, and so does
/// the poll before it stores the proof).
pub(in crate::server::data_availability) fn check_bridge_proof(
    abi_proof: &[u8],
    ct_hash: &[u8; 32],
) -> anyhow::Result<([u8; 32], [u8; 32])> {
    let (proof, range_hash) = avail_proof_of(abi_proof, ct_hash)?;
    let commitment = avail_cover::verify_avail_proof::<avail_cover::Host>(ct_hash, &proof)
        .map_err(|error| anyhow::anyhow!("the guest would refuse it: {error:?}"))?;
    Ok((range_hash, commitment))
}

impl RemotePosting {
    fn proof_options(&self, ct_hash: &[u8; 32]) -> anyhow::Result<(Vec<ProofOption>, Option<u32>)> {
        let Some(post) = self.post(ct_hash)? else {
            return Ok((Vec::new(), None));
        };
        let mut options = Vec::new();
        let mut unproven_block = None;
        match &post.state {
            PostState::Proven { abi_proof, .. } => options.push(ProofOption {
                range_hash: range_of(abi_proof, ct_hash)?,
                abi_proof: abi_proof.clone(),
            }),
            PostState::Posted { publication } => unproven_block = Some(publication.block_number),
            PostState::Intent { .. } => {}
        }
        for alternate in &post.alternates {
            if let Some(abi_proof) = &alternate.abi_proof {
                options.push(ProofOption {
                    range_hash: range_of(abi_proof, ct_hash)?,
                    abi_proof: abi_proof.clone(),
                });
            }
        }
        // A post with an alternate proof is covered even if its first inclusion has none yet.
        if !options.is_empty() {
            unproven_block = None;
        }
        Ok((options, unproven_block))
    }

    /// Take back the stored proofs that name one of `ranges`: the posts go back to awaiting a
    /// bridge proof, so the poll asks the bridge again. For a range VectorX does not back the way
    /// the proof says. Returns how many proofs were dropped.
    pub(in crate::server::data_availability) fn demote_ranges(
        &self,
        e3_id: U256,
        num_inputs: u64,
        ranges: &HashSet<[u8; 32]>,
    ) -> anyhow::Result<usize> {
        let mut dropped = 0;
        let mut seen = HashSet::new();
        for index in 0..num_inputs {
            let Some(bytes) = self.leaves.get(leaf_key(e3_id, index))? else {
                continue;
            };
            let record = decode_leaf(&bytes)?;
            if !seen.insert(record.ct_hash) {
                continue;
            }
            let Some(mut post) = self.post(&record.ct_hash)? else {
                continue;
            };
            let mut changed = false;
            if let PostState::Proven {
                publication,
                abi_proof,
            } = &post.state
            {
                if ranges.contains(&range_of(abi_proof, &record.ct_hash)?) {
                    post.state = PostState::Posted {
                        publication: publication.clone(),
                    };
                    post.updated_at = wall_clock_seconds();
                    post.gave_up = false;
                    changed = true;
                    dropped += 1;
                }
            }
            for alternate in &mut post.alternates {
                if let Some(abi_proof) = &alternate.abi_proof {
                    if ranges.contains(&range_of(abi_proof, &record.ct_hash)?) {
                        alternate.abi_proof = None;
                        alternate.posted_at = wall_clock_seconds();
                        changed = true;
                        dropped += 1;
                    }
                }
            }
            if changed {
                self.save_post(&post)?;
                lock(&self.polled).remove(&record.ct_hash);
            }
        }
        Ok(dropped)
    }

    /// Whether a re-post of one of the round's leaves still awaits its bridge proof. When it gets
    /// one, the choice of ranges, and so the cover's journal, can change.
    pub(in crate::server::data_availability) fn has_unproven_alternates(
        &self,
        e3_id: U256,
        num_inputs: u64,
    ) -> anyhow::Result<bool> {
        for index in 0..num_inputs {
            let Some(bytes) = self.leaves.get(leaf_key(e3_id, index))? else {
                continue;
            };
            let record = decode_leaf(&bytes)?;
            if let Some(post) = self.post(&record.ct_hash)? {
                if post
                    .alternates
                    .iter()
                    .any(|alternate| alternate.abi_proof.is_none())
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn collect(&self, e3_id: U256, num_inputs: u64) -> anyhow::Result<Collected> {
        let mut collected = Collected {
            leaves: Vec::new(),
            missing: Vec::new(),
            options: HashMap::new(),
            unproven_blocks: HashSet::new(),
        };
        let mut seen = HashSet::new();
        for index in 0..num_inputs {
            let Some(bytes) = self.leaves.get(leaf_key(e3_id, index))? else {
                collected.missing.push(index);
                continue;
            };
            let record = decode_leaf(&bytes)?;
            if seen.insert(record.ct_hash) {
                let (options, unproven_block) = self.proof_options(&record.ct_hash)?;
                if !options.is_empty() {
                    collected.options.insert(record.ct_hash, options);
                } else if let Some(block) = unproven_block {
                    collected.unproven_blocks.insert(block);
                }
            }
            if !collected.options.contains_key(&record.ct_hash) {
                collected.missing.push(index);
                continue;
            }
            collected.leaves.push((index, record));
        }
        Ok(collected)
    }

    /// The leaf of every input of a round with its bridge proof, or the indices that lack either.
    /// A round is ready only when every index below `num_inputs` has both: the L1 count is the
    /// authority, so an input the server has not seen is missing.
    pub(in crate::server::data_availability) fn availability_inputs(
        &self,
        e3_id: U256,
        num_inputs: u64,
    ) -> anyhow::Result<AvailabilityInputs> {
        let collected = self.collect(e3_id, num_inputs)?;
        if !collected.missing.is_empty() {
            return Ok(AvailabilityInputs::NotReady {
                missing: collected.missing,
            });
        }
        let chosen = choose_proofs(&collected.options);
        let leaves = collected
            .leaves
            .into_iter()
            .map(|(index, record)| CoverLeaf {
                index,
                ct_hash: record.ct_hash,
                commitment: record.commitment,
                slot: record.slot,
                parent_plus_one: record.parent_index_plus_one,
                abi_proof: collected.options[&record.ct_hash][chosen[&record.ct_hash]]
                    .abi_proof
                    .clone(),
            })
            .collect();
        Ok(AvailabilityInputs::Ready(leaves))
    }

    /// The ranges the proofs of a round name now and, counting the posts without a proof, the
    /// ranges they are projected to name.
    pub(in crate::server::data_availability) fn range_counts(
        &self,
        e3_id: U256,
        num_inputs: u64,
    ) -> anyhow::Result<RangeCounts> {
        let collected = self.collect(e3_id, num_inputs)?;
        let chosen = choose_proofs(&collected.options);
        let distinct: HashSet<[u8; 32]> = chosen
            .iter()
            .map(|(hash, option)| collected.options[hash][*option].range_hash)
            .collect();
        let buckets: HashSet<u32> = collected
            .unproven_blocks
            .iter()
            .map(|block| block / BLOCKS_PER_RANGE)
            .collect();
        Ok(RangeCounts {
            distinct: distinct.len(),
            projected: distinct.len() + buckets.len(),
        })
    }

    /// The objects to re-post so that `eliminate` of the round's ranges lose every leaf: the
    /// sparsest ranges first (fewest leaves), so the fewest posts. Empty while a re-post still waits
    /// for its proof (the count it will change is not known yet). An object that was re-posted once
    /// is not re-posted again.
    pub(in crate::server::data_availability) fn consolidation_plan(
        &self,
        e3_id: U256,
        num_inputs: u64,
        eliminate: usize,
    ) -> anyhow::Result<Vec<[u8; 32]>> {
        let collected = self.collect(e3_id, num_inputs)?;
        let chosen = choose_proofs(&collected.options);
        let mut by_range: HashMap<[u8; 32], Vec<[u8; 32]>> = HashMap::new();
        for (hash, option) in &chosen {
            by_range
                .entry(collected.options[hash][*option].range_hash)
                .or_default()
                .push(*hash);
        }
        let mut ranges: Vec<_> = by_range.into_iter().collect();
        ranges.sort_by(|(range_a, hashes_a), (range_b, hashes_b)| {
            hashes_a
                .len()
                .cmp(&hashes_b.len())
                .then(range_a.cmp(range_b))
        });
        let now = wall_clock_seconds();
        let mut plan = Vec::new();
        for (_, hashes) in ranges.into_iter().take(eliminate) {
            for hash in hashes {
                let Some(post) = self.post(&hash)? else {
                    continue;
                };
                if post
                    .alternates
                    .iter()
                    .any(|alternate| alternate.abi_proof.is_none())
                {
                    return Ok(Vec::new());
                }
                if post.alternates.is_empty() && repost_is_due(&post, now) {
                    plan.push(hash);
                }
            }
        }
        plan.sort_unstable();
        Ok(plan)
    }

    /// Note a re-post of an object: its bridge proof is awaited like the first one's.
    pub(in crate::server::data_availability) fn record_repost(
        &self,
        ct_hash: &[u8; 32],
        publication: PendingPublication,
    ) -> anyhow::Result<()> {
        let mut record = self
            .post(ct_hash)?
            .ok_or_else(|| anyhow::anyhow!("no post of this object to add an inclusion to"))?;
        record.alternates.push(Alternate {
            publication,
            abi_proof: None,
            posted_at: wall_clock_seconds(),
        });
        self.save_post(&record)
    }
}

impl AvailabilityService {
    /// Re-post the objects `consolidation_plan` names, one burst, each through one signer of the
    /// pool: they land in the same few Avail blocks, so the ranges they were in lose their leaves
    /// once the bridge proves the new inclusions. Returns how many were posted. Each re-post costs
    /// an Avail fee again, which is why it runs only past the range alert's critical level and
    /// when `AVAIL_CONSOLIDATE_RANGES` allows it.
    pub(in crate::server::data_availability) async fn repost_for_consolidation(
        &self,
        e3_id: U256,
        num_inputs: u64,
        eliminate: usize,
    ) -> anyhow::Result<usize> {
        let Some(remote) = self.remote_posting().map(Arc::clone) else {
            return Ok(0);
        };
        if remote.publishers.is_empty() {
            return Ok(0);
        }
        let plan = remote.consolidation_plan(e3_id, num_inputs, eliminate)?;
        let mut posted = 0;
        for batch in plan.chunks(remote.publishers.len()) {
            let mut tasks = JoinSet::new();
            for (signer, hash) in batch.iter().enumerate() {
                // The attempt is recorded before the broadcast, so that a failure or a stop
                // during it is not paid for again at once.
                let started = remote.post(hash)?.map(|mut post| {
                    post.repost_attempts += 1;
                    post.repost_last = wall_clock_seconds();
                    remote.save_post(&post)
                });
                if !matches!(started, Some(Ok(()))) {
                    continue;
                }
                // The staged copy, or what Avail holds of the first post.
                let bytes = match self.remote_object(e3_id, B256::from(*hash))? {
                    Some(bytes) => bytes,
                    None => match self.read_back_input(B256::from(*hash)).await {
                        Ok(bytes) => bytes,
                        Err(error) => {
                            warn!(
                                "[e3_id={e3_id}] Could not read 0x{} back to re-post it: {error:#}",
                                hex::encode(hash)
                            );
                            continue;
                        }
                    },
                };
                let publisher = Arc::clone(&remote.publishers[signer]);
                let hash = *hash;
                tasks.spawn(async move { (hash, publisher.publish(&bytes).await) });
            }
            // Every broadcast is settled: dropping the set would abort a publish on its way.
            while let Some(finished) = tasks.join_next().await {
                let (hash, result) = match finished {
                    Ok(finished) => finished,
                    Err(error) => {
                        warn!("[e3_id={e3_id}] A re-post did not finish: {error}");
                        continue;
                    }
                };
                match result {
                    Ok(publication) if publication.content_hash == hash => {
                        match remote.record_repost(&hash, publication) {
                            Ok(()) => posted += 1,
                            Err(error) => warn!(
                                "[e3_id={e3_id}] Could not record the re-post of 0x{}: {error:#}",
                                hex::encode(hash)
                            ),
                        }
                    }
                    Ok(_) => {
                        warn!("[e3_id={e3_id}] Avail returned another content hash for a re-post")
                    }
                    Err(error) => warn!(
                        "[e3_id={e3_id}] Could not re-post 0x{} to Avail: {error:#}",
                        hex::encode(hash)
                    ),
                }
            }
        }
        Ok(posted)
    }
}

/// A re-post that failed or was interrupted is tried again after an hour, then two, and no more
/// than `REPOST_ATTEMPT_CAP` times: each attempt can pay an Avail fee.
const REPOST_ATTEMPT_CAP: u32 = 3;
const REPOST_BACKOFF_SECONDS: u64 = 3_600;

fn repost_is_due(post: &PostRecord, now: u64) -> bool {
    post.repost_attempts < REPOST_ATTEMPT_CAP
        && (post.repost_attempts == 0
            || now
                >= post
                    .repost_last
                    .saturating_add(REPOST_BACKOFF_SECONDS << (post.repost_attempts - 1).min(10)))
}

/// For each object, the index of the proof to use. Objects with one proof have no choice; for the
/// others a proof in a range that is already in use wins, and then the range that serves the most
/// objects still open (greedy set cover; ties go to the smaller range hash so the choice is
/// deterministic).
fn choose_proofs(options: &HashMap<[u8; 32], Vec<ProofOption>>) -> HashMap<[u8; 32], usize> {
    let mut chosen = HashMap::with_capacity(options.len());
    let mut in_use = HashSet::new();
    for (hash, proofs) in options {
        if proofs.len() == 1 {
            chosen.insert(*hash, 0);
            in_use.insert(proofs[0].range_hash);
        }
    }
    let mut open: Vec<&[u8; 32]> = options
        .iter()
        .filter(|(hash, _)| !chosen.contains_key(*hash))
        .map(|(hash, _)| hash)
        .collect();
    open.retain(|hash| {
        match options[*hash]
            .iter()
            .position(|option| in_use.contains(&option.range_hash))
        {
            Some(position) => {
                chosen.insert(**hash, position);
                false
            }
            None => true,
        }
    });
    while !open.is_empty() {
        let mut served: HashMap<[u8; 32], usize> = HashMap::new();
        for hash in &open {
            // A range counts once per object, however many of its proofs name it.
            let ranges: HashSet<_> = options[*hash].iter().map(|o| o.range_hash).collect();
            for range in ranges {
                *served.entry(range).or_default() += 1;
            }
        }
        let (best, _) = served
            .into_iter()
            .max_by(|(range_a, count_a), (range_b, count_b)| {
                count_a.cmp(count_b).then(range_b.cmp(range_a))
            })
            .expect("an open object has a proof");
        open.retain(|hash| {
            match options[*hash]
                .iter()
                .position(|option| option.range_hash == best)
            {
                Some(position) => {
                    chosen.insert(**hash, position);
                    false
                }
                None => true,
            }
        });
    }
    chosen
}

/// Where one input of a round sits on Avail.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LeafCoordinates {
    pub index: u64,
    pub ct_hash: String,
    /// `None` until the input is posted.
    pub avail_block_hash: Option<String>,
    pub avail_block_number: Option<u32>,
    pub extrinsic_index: Option<u32>,
    /// The ABI-encoded bridge proof, once the post is proven.
    pub bridge_proof: Option<String>,
    /// Re-posts of the same bytes (range consolidation), each with its proof once proven: any of
    /// them proves the input available.
    pub alternates: Vec<AlternateCoordinates>,
}

/// A re-post of an input.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AlternateCoordinates {
    pub avail_block_hash: String,
    pub avail_block_number: u32,
    pub extrinsic_index: u32,
    pub bridge_proof: Option<String>,
}

/// A page of [`LeafCoordinates`], in index order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CoordinatesPage {
    pub leaves: Vec<LeafCoordinates>,
    /// The index to ask for next, when there are more.
    pub next: Option<u64>,
}

impl RemotePosting {
    /// The Avail coordinates of the round's inputs from `from` on, at most `limit`. Independent of
    /// the cover: a voter or a replacement operator can post a missing ciphertext, or rebuild the
    /// cover, from these and the public chains alone.
    pub(in crate::server::data_availability) fn coordinates(
        &self,
        e3_id: U256,
        from: u64,
        limit: usize,
    ) -> anyhow::Result<CoordinatesPage> {
        let mut leaves = Vec::new();
        let mut next = None;
        for entry in self
            .leaves
            .range(leaf_key(e3_id, from)..=leaf_key(e3_id, u64::MAX))
        {
            let (key, bytes) = entry?;
            let index = u64::from_be_bytes(key[32..].try_into()?);
            if leaves.len() == limit {
                next = Some(index);
                break;
            }
            let record = decode_leaf(&bytes)?;
            let post = self.post(&record.ct_hash)?;
            let alternates = post
                .as_ref()
                .map(|post| {
                    post.alternates
                        .iter()
                        .map(|alternate| AlternateCoordinates {
                            avail_block_hash: alternate.publication.block_hash.clone(),
                            avail_block_number: alternate.publication.block_number,
                            extrinsic_index: alternate.publication.extrinsic_index,
                            bridge_proof: alternate
                                .abi_proof
                                .clone()
                                .map(alloy::hex::encode_prefixed),
                        })
                        .collect()
                })
                .unwrap_or_default();
            let (publication, proof) = match post.map(|post| post.state) {
                Some(PostState::Posted { publication }) => (Some(publication), None),
                Some(PostState::Proven {
                    publication,
                    abi_proof,
                }) => (Some(publication), Some(abi_proof)),
                _ => (None, None),
            };
            leaves.push(LeafCoordinates {
                index,
                ct_hash: alloy::hex::encode_prefixed(record.ct_hash),
                avail_block_hash: publication.as_ref().map(|post| post.block_hash.clone()),
                avail_block_number: publication.as_ref().map(|post| post.block_number),
                extrinsic_index: publication.as_ref().map(|post| post.extrinsic_index),
                bridge_proof: proof.map(alloy::hex::encode_prefixed),
                alternates,
            });
        }
        Ok(CoordinatesPage { leaves, next })
    }
}

#[cfg(test)]
pub(in crate::server::data_availability) mod tests {
    use super::super::tests::{bytes_of, input, record, stage, E3};
    use super::super::*;
    use super::*;
    use crate::server::data_availability::tests::{default_relay, temporary_db, test_service_on};
    use alloy::primitives::keccak256;
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// A bridge proof for `ct_hash` under `range_hash`; its paths are placeholders, since the
    /// server reads only the range and the leaf.
    pub(in crate::server::data_availability) fn abi_proof(
        ct_hash: [u8; 32],
        range_hash: [u8; 32],
    ) -> Vec<u8> {
        AvailMerkleProofInput {
            dataRootProof: vec![B256::repeat_byte(1)],
            leafProof: Vec::new(),
            rangeHash: range_hash.into(),
            dataRootIndex: U256::from(3),
            blobRoot: B256::repeat_byte(2),
            bridgeRoot: B256::ZERO,
            leaf: ct_hash.into(),
            leafIndex: U256::ZERO,
        }
        .abi_encode()
    }

    /// A bridge proof the native check accepts: a lone blob and a lone data root, so every path is
    /// empty. `range_hash` is whatever the test wants the proof to name.
    pub(in crate::server::data_availability) fn valid_abi_proof(
        ct_hash: [u8; 32],
        range_hash: [u8; 32],
    ) -> Vec<u8> {
        AvailMerkleProofInput {
            dataRootProof: Vec::new(),
            leafProof: Vec::new(),
            rangeHash: range_hash.into(),
            dataRootIndex: U256::ZERO,
            blobRoot: keccak256(ct_hash),
            bridgeRoot: B256::ZERO,
            leaf: ct_hash.into(),
            leafIndex: U256::ZERO,
        }
        .abi_encode()
    }

    pub(in crate::server::data_availability) fn range(n: u8) -> [u8; 32] {
        [n; 32]
    }

    /// Store a post of `ct_hash` that the bridge has proven (`proof`) or not.
    pub(in crate::server::data_availability) fn seed_post(
        service: &AvailabilityService,
        ct_hash: [u8; 32],
        block: u32,
        proof: Option<Vec<u8>>,
    ) {
        let publication = PendingPublication {
            content_hash: ct_hash,
            block_hash: "0x01".to_owned(),
            block_number: block,
            extrinsic_index: 0,
        };
        let state = match proof {
            Some(abi_proof) => PostState::Proven {
                publication,
                abi_proof,
            },
            None => PostState::Posted { publication },
        };
        service
            .remote_posting()
            .unwrap()
            .save_post(&PostRecord {
                schema_version: POST_SCHEMA_VERSION,
                content_hash: ct_hash,
                e3_id: E3.to_string(),
                state,
                updated_at: wall_clock_seconds(),
                gave_up: false,
                alternates: Vec::new(),
                repost_attempts: 0,
                repost_last: 0,
            })
            .unwrap();
    }

    /// The re-posts of an object: `None` while the bridge has no proof for one.
    pub(in crate::server::data_availability) fn alternates_of(
        service: &AvailabilityService,
        ct_hash: [u8; 32],
    ) -> Vec<Option<Vec<u8>>> {
        service
            .remote_posting()
            .unwrap()
            .post(&ct_hash)
            .unwrap()
            .unwrap()
            .alternates
            .into_iter()
            .map(|alternate| alternate.abi_proof)
            .collect()
    }

    fn ct(index: u64) -> [u8; 32] {
        keccak256(bytes_of(index)).0
    }

    fn service(db: &Db) -> AvailabilityService {
        let posting = RemotePosting::new(db, Vec::new(), None).unwrap();
        let mut service = test_service_on(db, 1 << 24, default_relay());
        service.remote_posting = Some(Arc::new(posting));
        service
    }

    fn ready(inputs: AvailabilityInputs) -> Vec<CoverLeaf> {
        match inputs {
            AvailabilityInputs::Ready(leaves) => leaves,
            AvailabilityInputs::NotReady { missing } => panic!("not ready: {missing:?}"),
        }
    }

    #[test]
    fn every_input_needs_a_leaf_record_and_a_bridge_proof() {
        let db = temporary_db();
        let service = service(&db);
        let posting = service.remote_posting().unwrap();
        // Leaf records for 0..4; input 1 is not proven, input 2 only posted, input 4 has no record.
        record(&service, 4);
        seed_post(&service, ct(0), 1, Some(abi_proof(ct(0), range(1))));
        seed_post(&service, ct(2), 2, None);
        seed_post(&service, ct(3), 3, Some(abi_proof(ct(3), range(1))));

        assert_eq!(
            posting.availability_inputs(E3, 5).unwrap(),
            AvailabilityInputs::NotReady {
                missing: vec![1, 2, 4]
            }
        );

        seed_post(&service, ct(1), 1, Some(abi_proof(ct(1), range(1))));
        seed_post(&service, ct(2), 2, Some(abi_proof(ct(2), range(2))));
        let leaves = ready(posting.availability_inputs(E3, 4).unwrap());
        assert_eq!(
            leaves.iter().map(|leaf| leaf.index).collect::<Vec<_>>(),
            [0, 1, 2, 3]
        );
        let first = input(2);
        assert_eq!(leaves[2].ct_hash, first.ciphertext_hash.0);
        assert_eq!(leaves[2].commitment, first.commitment.0);
        assert_eq!(leaves[2].slot, <[u8; 20]>::from(first.slot));
        assert_eq!(leaves[2].parent_plus_one, first.parent_index_plus_one);
        assert_eq!(leaves[2].abi_proof, abi_proof(ct(2), range(2)));
        // The L1 count is the authority: one more input than the index holds is missing.
        assert_eq!(
            posting.availability_inputs(E3, 5).unwrap(),
            AvailabilityInputs::NotReady { missing: vec![4] }
        );
    }

    /// Per leaf the proof that keeps the distinct ranges fewest is used, and a range already needed
    /// by an object without a choice is preferred.
    #[test]
    fn alternates_let_the_cover_name_fewer_ranges() {
        let db = temporary_db();
        let service = service(&db);
        let posting = service.remote_posting().unwrap();
        record(&service, 6);
        // Objects 0..3 sit in ranges 1..4 alone; 4 and 5 share range 9.
        for index in 0..4u64 {
            seed_post(
                &service,
                ct(index),
                index as u32,
                Some(abi_proof(ct(index), range(index as u8 + 1))),
            );
        }
        for index in 4..6u64 {
            seed_post(
                &service,
                ct(index),
                index as u32,
                Some(abi_proof(ct(index), range(9))),
            );
        }
        assert_eq!(
            posting.range_counts(E3, 6).unwrap(),
            RangeCounts {
                distinct: 5,
                projected: 5
            }
        );

        // Objects 0..3 were re-posted into range 9 too (and 3 also into range 7).
        for index in 0..4u64 {
            let mut post = posting.post(&ct(index)).unwrap().unwrap();
            post.alternates.push(Alternate {
                publication: PendingPublication {
                    content_hash: ct(index),
                    block_hash: "0x02".to_owned(),
                    block_number: 100,
                    extrinsic_index: 0,
                },
                abi_proof: Some(abi_proof(ct(index), range(9))),
                posted_at: wall_clock_seconds(),
            });
            posting.save_post(&post).unwrap();
        }
        assert_eq!(posting.range_counts(E3, 6).unwrap().distinct, 1);
        let leaves = ready(posting.availability_inputs(E3, 6).unwrap());
        assert!(leaves
            .iter()
            .all(|leaf| leaf.abi_proof == abi_proof(leaf.ct_hash, range(9))));
    }

    /// With no object holding a range, the range that serves most open objects wins.
    #[test]
    fn the_greedy_choice_covers_the_most_objects_with_the_fewest_ranges() {
        let mut options: HashMap<[u8; 32], Vec<ProofOption>> = HashMap::new();
        let option = |range_byte: u8| ProofOption {
            range_hash: range(range_byte),
            abi_proof: vec![range_byte],
        };
        // Ranges: A serves {1,2,3}, B serves {3,4}, C serves {4}. The cover {A, B}... {A, C}
        // also has two ranges, but A then B is what the greedy order gives.
        options.insert([1; 32], vec![option(10), option(20)]);
        options.insert([2; 32], vec![option(10), option(30)]);
        options.insert([3; 32], vec![option(10), option(20)]);
        options.insert([4; 32], vec![option(20), option(30)]);
        let chosen = choose_proofs(&options);
        let ranges: HashSet<_> = chosen
            .iter()
            .map(|(hash, index)| options[hash][*index].range_hash)
            .collect();
        assert_eq!(ranges.len(), 2, "{ranges:?}");
        // Deterministic: the same options choose the same proofs.
        assert_eq!(chosen, choose_proofs(&options));
    }

    #[test]
    fn projected_ranges_count_the_blocks_of_posts_without_a_proof() {
        let db = temporary_db();
        let service = service(&db);
        let posting = service.remote_posting().unwrap();
        record(&service, 5);
        seed_post(&service, ct(0), 10, Some(abi_proof(ct(0), range(1))));
        // Blocks 400 and 800 are in different 384-block buckets, 401 shares one with 400.
        seed_post(&service, ct(1), 400, None);
        seed_post(&service, ct(2), 401, None);
        seed_post(&service, ct(3), 800, None);
        // No post at all counts for nothing.
        assert_eq!(
            posting.range_counts(E3, 5).unwrap(),
            RangeCounts {
                distinct: 1,
                projected: 3
            }
        );
    }

    #[test]
    fn coordinates_are_served_a_page_at_a_time_with_proofs_once_proven() {
        let db = temporary_db();
        let service = service(&db);
        record(&service, 5);
        seed_post(&service, ct(0), 11, Some(abi_proof(ct(0), range(1))));
        seed_post(&service, ct(1), 12, None);

        let first = service.leaf_coordinates(E3, 0, 2).unwrap().unwrap();
        assert_eq!(first.next, Some(2));
        assert_eq!(first.leaves[0].avail_block_number, Some(11));
        assert!(first.leaves[0].bridge_proof.is_some());
        assert_eq!(first.leaves[1].avail_block_number, Some(12));
        assert!(first.leaves[1].bridge_proof.is_none());
        let rest = service.leaf_coordinates(E3, 2, 10).unwrap().unwrap();
        assert_eq!(rest.next, None);
        assert_eq!(
            rest.leaves
                .iter()
                .map(|leaf| leaf.index)
                .collect::<Vec<_>>(),
            [2, 3, 4]
        );
        assert!(rest
            .leaves
            .iter()
            .all(|leaf| leaf.avail_block_hash.is_none()));
    }

    /// A publisher whose blocks the test places, and whose bridge proof names the range of the
    /// block (`block / 4`).
    #[derive(Default)]
    struct PlacedAvail {
        next_block: AtomicU32,
        failing: std::sync::atomic::AtomicBool,
        paid: Mutex<Vec<(u32, [u8; 32])>>,
    }

    #[async_trait]
    impl DataAvailabilityPublisher for PlacedAvail {
        async fn publish(&self, bytes: &[u8]) -> anyhow::Result<PendingPublication> {
            let hash = keccak256(bytes).0;
            let block = self.next_block.load(Ordering::SeqCst);
            lock(&self.paid).push((block, hash));
            if self.failing.load(Ordering::SeqCst) {
                anyhow::bail!("timed out while waiting for Avail finality");
            }
            Ok(PendingPublication {
                content_hash: hash,
                block_hash: "0x01".to_owned(),
                block_number: block,
                extrinsic_index: 0,
            })
        }

        async fn proof(&self, publication: &PendingPublication) -> anyhow::Result<ProofStatus> {
            let range_hash = keccak256((publication.block_number / 4).to_be_bytes()).0;
            Ok(ProofStatus::Ready {
                reference: DataReference {
                    content_hash: publication.content_hash,
                    block_number: publication.block_number,
                    leaf_index: 0,
                },
                abi_proof: valid_abi_proof(publication.content_hash, range_hash),
            })
        }
    }

    /// Past the critical level the leaves of the sparsest range are re-posted once, into a block of a
    /// busier range; after the bridge proves the re-post the cover names one range fewer, and the
    /// leaves that were re-posted are not re-posted again.
    #[tokio::test]
    async fn consolidation_reposts_the_sparsest_range_and_the_cover_uses_the_new_inclusion() {
        let db = temporary_db();
        let avail = Arc::new(PlacedAvail::default());
        let posting = RemotePosting::new(
            &db,
            vec![Arc::clone(&avail) as Arc<dyn DataAvailabilityPublisher>],
            None,
        )
        .unwrap();
        let mut service = test_service_on(&db, 1 << 24, default_relay());
        service.remote_posting = Some(Arc::new(posting));
        record(&service, 9);
        (0..9).for_each(|index| stage(&service, index));
        // Inputs 0..8 are posted in blocks 3..=11: range 0 (blocks 0 to 3) holds one leaf, ranges
        // 1 and 2 four each.
        let posting = service.remote_posting().unwrap();
        for index in 0..9u64 {
            let block = index as u32 + 3;
            let range_hash = keccak256((block / 4).to_be_bytes()).0;
            seed_post(
                &service,
                ct(index),
                block,
                Some(abi_proof(ct(index), range_hash)),
            );
        }
        assert_eq!(posting.range_counts(E3, 9).unwrap().distinct, 3);
        lock(&avail.paid).clear();

        // Re-post into block 5, which is in range 1.
        avail.next_block.store(5, Ordering::SeqCst);
        let posted = service.repost_for_consolidation(E3, 9, 1).await.unwrap();
        assert_eq!(posted, 1);
        assert_eq!(lock(&avail.paid).as_slice(), &[(5, ct(0))]);
        assert_eq!(alternates_of(&service, ct(0)), [None]);
        // A re-post waits for its proof: nothing more is posted meanwhile.
        assert_eq!(service.repost_for_consolidation(E3, 9, 1).await.unwrap(), 0);
        assert_eq!(posting.range_counts(E3, 9).unwrap().distinct, 3);

        service.poll_proofs().await.unwrap();
        assert!(alternates_of(&service, ct(0))[0].is_some());
        assert_eq!(posting.range_counts(E3, 9).unwrap().distinct, 2);
        let leaves = ready(posting.availability_inputs(E3, 9).unwrap());
        assert_eq!(
            leaves[0].abi_proof,
            valid_abi_proof(ct(0), keccak256(1u32.to_be_bytes()).0)
        );
        assert_eq!(
            leaves[1].abi_proof,
            abi_proof(ct(1), keccak256(1u32.to_be_bytes()).0)
        );
        // The sparsest range is now another one, whose four leaves are re-posted; the object that
        // was re-posted already is not paid for again.
        assert_eq!(service.repost_for_consolidation(E3, 9, 1).await.unwrap(), 4);
        assert_eq!(
            lock(&avail.paid)
                .iter()
                .filter(|(_, hash)| *hash == ct(0))
                .count(),
            1
        );
    }

    /// A re-post that failed is recorded before it is broadcast and is not paid again at once; the
    /// other objects of the burst are posted whatever happens to it.
    #[tokio::test]
    async fn a_failed_repost_waits_before_it_is_tried_again() {
        let db = temporary_db();
        let avail = Arc::new(PlacedAvail::default());
        let posting = RemotePosting::new(
            &db,
            vec![Arc::clone(&avail) as Arc<dyn DataAvailabilityPublisher>],
            None,
        )
        .unwrap();
        let mut service = test_service_on(&db, 1 << 24, default_relay());
        service.remote_posting = Some(Arc::new(posting));
        record(&service, 4);
        (0..4).for_each(|index| stage(&service, index));
        for index in 0..4u64 {
            let range_hash = keccak256((index as u32 / 2).to_be_bytes()).0;
            seed_post(
                &service,
                ct(index),
                index as u32,
                Some(abi_proof(ct(index), range_hash)),
            );
        }
        avail.next_block.store(9, Ordering::SeqCst);
        avail.failing.store(true, Ordering::SeqCst);

        assert_eq!(service.repost_for_consolidation(E3, 4, 1).await.unwrap(), 0);
        let paid_once = lock(&avail.paid).len();
        assert_eq!(
            paid_once, 2,
            "the burst tried both leaves of the sparsest range"
        );
        // Recorded as attempted: the next trigger does not broadcast them again.
        assert_eq!(service.repost_for_consolidation(E3, 4, 1).await.unwrap(), 0);
        assert_eq!(lock(&avail.paid).len(), paid_once);
        let targets: Vec<[u8; 32]> = lock(&avail.paid).iter().map(|(_, hash)| *hash).collect();
        let posting = service.remote_posting().unwrap();
        for hash in &targets {
            let post = posting.post(hash).unwrap().unwrap();
            assert_eq!(post.repost_attempts, 1);
            assert!(post.alternates.is_empty());
        }

        // After the backoff it is tried again, and at the cap not any more.
        for attempt in 2..=REPOST_ATTEMPT_CAP + 1 {
            for hash in &targets {
                let mut post = posting.post(hash).unwrap().unwrap();
                post.repost_last = 0;
                posting.save_post(&post).unwrap();
            }
            service.repost_for_consolidation(E3, 4, 1).await.unwrap();
            let tried = (attempt as usize).min(REPOST_ATTEMPT_CAP as usize);
            assert_eq!(lock(&avail.paid).len(), 2 * tried, "attempt {attempt}");
        }
    }

    /// A bridge proof the guest would refuse is never stored as proven, and a re-post's proof
    /// shows in the coordinates.
    #[tokio::test]
    async fn the_native_check_guards_the_proofs_and_the_coordinates_show_reposts() {
        let hash = ct(0);
        assert!(check_bridge_proof(&valid_abi_proof(hash, range(1)), &hash).is_ok());
        // A flipped blob root, a proof for another object and garbage.
        let mut tampered =
            AvailMerkleProofInput::abi_decode(&valid_abi_proof(hash, range(1))).unwrap();
        tampered.blobRoot = B256::repeat_byte(9);
        assert!(check_bridge_proof(&tampered.abi_encode(), &hash).is_err());
        assert!(check_bridge_proof(&valid_abi_proof(hash, range(1)), &ct(1)).is_err());
        assert!(check_bridge_proof(&[1, 2, 3], &hash).is_err());

        let db = temporary_db();
        let service = service(&db);
        record(&service, 1);
        seed_post(&service, hash, 5, Some(valid_abi_proof(hash, range(1))));
        service
            .remote_posting()
            .unwrap()
            .record_repost(
                &hash,
                PendingPublication {
                    content_hash: hash,
                    block_hash: "0x07".to_owned(),
                    block_number: 77,
                    extrinsic_index: 2,
                },
            )
            .unwrap();
        let page = service.leaf_coordinates(E3, 0, 10).unwrap().unwrap();
        let alternates = &page.leaves[0].alternates;
        assert_eq!(alternates.len(), 1);
        assert_eq!(alternates[0].avail_block_number, 77);
        assert!(alternates[0].bridge_proof.is_none());
    }

    /// The largest page the route serves (`COORDINATES_MAX_LIMIT`) with proofs of real shape (11
    /// data-root and 4 blob siblings): what one request makes the server read and render.
    #[test]
    fn a_maximum_coordinates_page_is_bounded_in_records_and_bytes() {
        use super::super::tests::{posting_service, FakeAvail};
        let db = temporary_db();
        let avail = Arc::new(FakeAvail::default());
        let service = posting_service(&db, &[&avail]);
        const LEAVES: u64 = 5_000;
        const PAGE: usize = 500;
        record(&service, LEAVES);
        for index in 0..LEAVES {
            let ct_hash = keccak256(bytes_of(index)).0;
            let proof = AvailMerkleProofInput {
                dataRootProof: vec![B256::repeat_byte(1); 11],
                leafProof: vec![B256::repeat_byte(3); 4],
                rangeHash: B256::repeat_byte(7),
                dataRootIndex: U256::from(3),
                blobRoot: B256::repeat_byte(2),
                bridgeRoot: B256::ZERO,
                leaf: ct_hash.into(),
                leafIndex: U256::ZERO,
            }
            .abi_encode();
            seed_post(&service, ct_hash, 1, Some(proof));
        }
        let page = service.leaf_coordinates(E3, 0, PAGE).unwrap().unwrap();
        let body = serde_json::to_vec(&page).unwrap();
        assert_eq!(page.leaves.len(), PAGE);
        // About 1.9 KB a record: a page is under a megabyte, not the nine of the old 5,000.
        assert!(body.len() < 1_100_000, "{}", body.len());
    }
}
