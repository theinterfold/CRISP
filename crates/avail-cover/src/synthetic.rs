// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! Rounds that are valid by construction, for tests, fixtures and the guest's instruction budget.
//!
//! The Avail side follows the shapes the bridge returns: a blob tree over the blobs of one block,
//! padded to a power of two with zero leaves (a lone blob has an empty proof), and a binary
//! SHA-256 tree over the data roots of a range of blocks, padded with zeros to a fixed depth, whose
//! root is the range's commitment. The input tree is built the naive way, a full padded tree with
//! no zero-node shortcut, so it does not share its algorithm with [`crate::cover`].

use crate::{leaf_digest, AvailProof, Backend, Header, Host, Leaf};
use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};
use light_poseidon::{Poseidon, PoseidonHasher};

/// What a synthetic round looks like.
#[derive(Clone, Debug)]
pub struct Spec {
    pub chain_id: u64,
    pub program: [u8; 20],
    pub e3_id: [u8; 32],
    /// Leaves in the input tree.
    pub n: u64,
    /// Leaves (blobs) in each Avail block, at least 1; the last block may hold fewer.
    pub leaves_per_block: usize,
    /// Blocks under each data-root commitment, at least 1.
    pub blocks_per_range: usize,
    /// Depth of the data-root tree: 11 on the bridge (2,048 blocks per range).
    pub data_root_depth: usize,
    /// Distinguishes rounds with the same shape.
    pub seed: u64,
}

impl Spec {
    /// `n` leaves, one blob per block, 64 blocks per range, as a round posted steadily would be.
    pub fn new(n: u64) -> Self {
        Self {
            chain_id: 1,
            program: [0x11; 20],
            e3_id: pad_u64(1),
            n,
            leaves_per_block: 1,
            blocks_per_range: 64,
            data_root_depth: 11,
            seed: 0,
        }
    }
}

/// A round with its expected cover.
#[derive(Clone, Debug)]
pub struct Round {
    pub header: Header,
    pub leaves: Vec<Leaf>,
    /// The distinct data-root commitments, ascending.
    pub commitments: Vec<[u8; 32]>,
}

impl Round {
    /// The guest's input items: the header, then one item per leaf.
    pub fn items(&self) -> Vec<Vec<u8>> {
        let mut items = vec![self.header.encode().to_vec()];
        items.extend(self.leaves.iter().map(Leaf::encode));
        items
    }
}

pub fn pad_u64(value: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..].copy_from_slice(&value.to_be_bytes());
    out
}

/// The preimage of leaf `index` of the fixtures in `tests/data/poseidon-vectors.json`, which the
/// contract tests of the Aztec L1 program generated: `(ctHash, commitment, slot, parentPlusOne)`.
pub fn fixture_preimage(index: u64) -> ([u8; 32], [u8; 32], [u8; 20], u64) {
    let tagged = |tag: &str, value: u64| {
        let mut data = tag.as_bytes().to_vec();
        data.extend_from_slice(&pad_u64(value));
        Host::keccak256(&data)
    };
    let slot = tagged("slot", index % 7);
    let mut address = [0u8; 20];
    address.copy_from_slice(&slot[12..]);
    (
        tagged("ct", index),
        tagged("commitment", index),
        address,
        index % 5,
    )
}

/// The root of the full padded tree over `leaves`, hashed with circom Poseidon: depth
/// `max(ceil(log2 n), 1)`, padded on the right with zero leaves. The leaves are canonical big-endian
/// field elements.
pub fn naive_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    let mut poseidon = Poseidon::<Fr>::new_circom(2).unwrap();
    let host = Host::new();
    let width = leaves.len().max(2).next_power_of_two();
    let mut level: Vec<Fr> = leaves
        .iter()
        .map(|leaf| host.field_from_be(leaf).expect("canonical leaf"))
        .collect();
    level.resize(width, Fr::from(0u64));
    while level.len() > 1 {
        level = level
            .chunks_exact(2)
            .map(|pair| poseidon.hash(&[pair[0], pair[1]]).unwrap())
            .collect();
    }
    level[0].into_bigint().to_bytes_be().try_into().unwrap()
}

/// The root of a binary tree over `leaves` padded with zeros to `2^depth` leaves, and the sibling
/// path of every leaf, bottom up.
fn tree(
    leaves: &[[u8; 32]],
    depth: usize,
    hash: impl Fn(&[u8; 64]) -> [u8; 32],
) -> ([u8; 32], Vec<Vec<[u8; 32]>>) {
    assert!(leaves.len() <= 1 << depth);
    let mut level = leaves.to_vec();
    level.resize(1 << depth, [0; 32]);
    let mut paths = vec![Vec::new(); leaves.len()];
    for _ in 0..depth {
        for (index, path) in paths.iter_mut().enumerate() {
            let position = index >> path.len();
            path.push(level[position ^ 1]);
        }
        level = level
            .chunks_exact(2)
            .map(|pair| {
                let mut buffer = [0u8; 64];
                buffer[..32].copy_from_slice(&pair[0]);
                buffer[32..].copy_from_slice(&pair[1]);
                hash(&buffer)
            })
            .collect();
    }
    (level[0], paths)
}

/// The round `spec` describes.
pub fn round(spec: &Spec) -> Round {
    assert!(spec.n >= 1 && spec.leaves_per_block >= 1 && spec.blocks_per_range >= 1);
    let word = |tag: &str, a: u64, b: u64| {
        let mut data = tag.as_bytes().to_vec();
        data.extend_from_slice(&spec.seed.to_be_bytes());
        data.extend_from_slice(&a.to_be_bytes());
        data.extend_from_slice(&b.to_be_bytes());
        Host::keccak256(&data)
    };
    let keccak = |buffer: &[u8; 64]| Host::keccak256(buffer);
    let sha = |buffer: &[u8; 64]| Host::sha256(&[buffer]);

    let n = spec.n as usize;
    let blocks: Vec<std::ops::Range<usize>> = (0..n)
        .step_by(spec.leaves_per_block)
        .map(|start| start..(start + spec.leaves_per_block).min(n))
        .collect();

    // Per block: the blob tree over its leaves.
    struct Block {
        blob_root: [u8; 32],
        bridge_root: [u8; 32],
        paths: Vec<Vec<[u8; 32]>>,
        data_root: [u8; 32],
    }
    let ct_hashes: Vec<[u8; 32]> = (0..spec.n).map(|i| word("ct", i, 0)).collect();
    let blocks_data: Vec<Block> = blocks
        .iter()
        .enumerate()
        .map(|(block, range)| {
            let blob_leaves: Vec<[u8; 32]> = ct_hashes[range.clone()]
                .iter()
                .map(|ct_hash| Host::keccak256(ct_hash))
                .collect();
            let depth = blob_leaves.len().next_power_of_two().trailing_zeros() as usize;
            let (blob_root, paths) = tree(&blob_leaves, depth, keccak);
            // Most blocks carry no bridge messages; some do.
            let bridge_root = if block % 5 == 4 {
                word("bridge", block as u64, 0)
            } else {
                [0; 32]
            };
            let mut buffer = [0u8; 64];
            buffer[..32].copy_from_slice(&blob_root);
            buffer[32..].copy_from_slice(&bridge_root);
            Block {
                blob_root,
                bridge_root,
                paths,
                data_root: Host::keccak256(&buffer),
            }
        })
        .collect();

    // Per range: the data-root tree over the data roots of its blocks.
    let mut leaves = Vec::with_capacity(n);
    let mut commitments = Vec::new();
    for (range_index, group) in blocks_data.chunks(spec.blocks_per_range).enumerate() {
        let data_roots: Vec<[u8; 32]> = group.iter().map(|block| block.data_root).collect();
        let (commitment, data_paths) = tree(&data_roots, spec.data_root_depth, sha);
        commitments.push(commitment);
        for (offset, block) in group.iter().enumerate() {
            let block_index = range_index * spec.blocks_per_range + offset;
            for (position, leaf_index) in blocks[block_index].clone().enumerate() {
                let (_, commitment_word, slot, parent_plus_one) =
                    fixture_preimage(leaf_index as u64);
                leaves.push(Leaf {
                    ct_hash: ct_hashes[leaf_index],
                    commitment: commitment_word,
                    slot,
                    parent_plus_one,
                    proof: AvailProof {
                        blob_root: block.blob_root,
                        bridge_root: block.bridge_root,
                        leaf_index: position as u64,
                        leaf_proof: block.paths[position].clone(),
                        data_root_index: offset as u64,
                        data_root_proof: data_paths[offset].clone(),
                    },
                });
            }
        }
    }
    commitments.sort_unstable();
    commitments.dedup();

    let digests: Vec<[u8; 32]> = leaves
        .iter()
        .map(|leaf| {
            leaf_digest::<Host>(
                &leaf.ct_hash,
                &leaf.commitment,
                &leaf.slot,
                leaf.parent_plus_one,
            )
            .unwrap()
        })
        .collect();
    Round {
        header: Header {
            chain_id: spec.chain_id,
            program: spec.program,
            e3_id: spec.e3_id,
            n: spec.n,
            root: naive_root(&digests),
        },
        leaves,
        commitments,
    }
}

/// `a` and `b` canonical, and `Poseidon(a, b)` as the host computes it.
pub type PairCase = ([u8; 32], [u8; 32], [u8; 32]);

fn limbs_be(value: &[u8; 32]) -> [u64; 4] {
    let mut out = [0u64; 4];
    for (limb, chunk) in out.iter_mut().zip(value.chunks_exact(8)) {
        *limb = u64::from_be_bytes(chunk.try_into().unwrap());
    }
    out
}

fn from_limbs_be(limbs: [u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (chunk, limb) in out.chunks_exact_mut(8).zip(limbs) {
        chunk.copy_from_slice(&limb.to_be_bytes());
    }
    out
}

fn mod_p(value: &[u8; 32]) -> [u8; 32] {
    Fr::from_be_bytes_mod_order(value)
        .into_bigint()
        .to_bytes_be()
        .try_into()
        .unwrap()
}

/// `k * p` as a 256-bit big-endian value, for `k <= 5`.
fn multiple_of_modulus(k: u64) -> [u8; 32] {
    let p = limbs_be(&crate::FIELD_MODULUS_BE);
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in (0..4).rev() {
        let product = u128::from(p[i]) * u128::from(k) + carry;
        out[i] = product as u64;
        carry = product >> 64;
    }
    assert_eq!(carry, 0, "{k} * p does not fit 256 bits");
    from_limbs_be(out)
}

fn add_small(value: &[u8; 32], delta: i8) -> [u8; 32] {
    let mut limbs = limbs_be(value);
    let mut carry = false;
    let (low, borrow_or_carry) = if delta >= 0 {
        limbs[3].overflowing_add(delta as u64)
    } else {
        limbs[3].overflowing_sub(delta.unsigned_abs() as u64)
    };
    limbs[3] = low;
    if borrow_or_carry {
        carry = true;
    }
    let mut i = 3;
    while carry {
        i -= 1;
        let (next, wrapped) = if delta >= 0 {
            limbs[i].overflowing_add(1)
        } else {
            limbs[i].overflowing_sub(1)
        };
        limbs[i] = next;
        carry = wrapped;
    }
    from_limbs_be(limbs)
}

/// Field elements at the edges of the representation: `0, 1, 2, p-2, p-1, (p+1)/2`, and 32-bit
/// limb patterns of `0xFFFFFFFF` and `0` (the top limb zero, so each is below `p`).
pub fn edge_values() -> Vec<[u8; 32]> {
    let one = pad_u64(1);
    let p = crate::FIELD_MODULUS_BE;
    let mut half = limbs_be(&p);
    // (p + 1) / 2 = (p >> 1) + 1 for odd p.
    let mut carry = 0;
    for limb in &mut half {
        let next = *limb & 1;
        *limb = (*limb >> 1) | (carry << 63);
        carry = next;
    }
    let mut values = vec![
        [0u8; 32],
        one,
        pad_u64(2),
        add_small(&p, -2),
        add_small(&p, -1),
        add_small(&from_limbs_be(half), 1),
    ];
    for mask in 0u32..128 {
        let mut value = [0u8; 32];
        for limb in 0..7 {
            if mask >> limb & 1 == 1 {
                value[4 + 4 * limb..8 + 4 * limb].copy_from_slice(&[0xff; 4]);
            }
        }
        values.push(value);
    }
    values
}

/// The pairs the accelerated Poseidon is checked on, with the host's hash of each: every ordered
/// pair of the first six edge values (asymmetric pairs catch a transposed MDS or an S-box in the
/// wrong place), equal pairs and the limb patterns against fixed partners, the chain
/// `(zero_k, zero_k)` of the tree's zero nodes, and `random` pairs of pseudo-random elements.
pub fn pair_cases(random: usize) -> Vec<PairCase> {
    let mut host = Host::new();
    let edges = edge_values();
    let mut pairs: Vec<([u8; 32], [u8; 32])> = Vec::new();
    for a in &edges[..6] {
        for b in &edges[..6] {
            pairs.push((*a, *b));
        }
    }
    for pattern in &edges[6..] {
        pairs.push((*pattern, *pattern));
        pairs.push((*pattern, edges[4]));
        pairs.push((edges[3], *pattern));
    }
    let mut zero = [0u8; 32];
    for _ in 0..17 {
        pairs.push((zero, zero));
        let element = host.field_from_be(&zero).unwrap();
        let next = host.hash2(&element, &element);
        zero = next.into_bigint().to_bytes_be().try_into().unwrap();
    }
    for i in 0..random as u64 {
        let mut a = Host::keccak256(&[b"pair-a".as_slice(), &i.to_be_bytes()].concat());
        let mut b = Host::keccak256(&[b"pair-b".as_slice(), &i.to_be_bytes()].concat());
        // Cover the whole range of 256-bit digests, reduced.
        a = mod_p(&a);
        b = mod_p(&b);
        pairs.push((a, b));
    }
    pairs
        .into_iter()
        .map(|(a, b)| {
            let hash = host.hash2(
                &host.field_from_be(&a).unwrap(),
                &host.field_from_be(&b).unwrap(),
            );
            (a, b, hash.into_bigint().to_bytes_be().try_into().unwrap())
        })
        .collect()
}

/// 256-bit digests and what they reduce to modulo `p`: the boundaries `k*p - 1, k*p, k*p + 1` for
/// `k = 1..=5`, zero, one, `p - 1`, `2^256 - 1` and a few arbitrary values.
pub fn digest_cases() -> Vec<([u8; 32], [u8; 32])> {
    let mut digests = vec![
        [0u8; 32],
        pad_u64(1),
        add_small(&crate::FIELD_MODULUS_BE, -1),
        [0xff; 32],
    ];
    for k in 1..=5 {
        let multiple = multiple_of_modulus(k);
        digests.push(add_small(&multiple, -1));
        digests.push(multiple);
        digests.push(add_small(&multiple, 1));
    }
    for i in 0..64u64 {
        digests.push(Host::keccak256(
            &[b"digest".as_slice(), &i.to_be_bytes()].concat(),
        ));
    }
    digests
        .into_iter()
        .map(|digest| (digest, mod_p(&digest)))
        .collect()
}

/// An input the cover must refuse, as the guest's items.
#[derive(Clone, Debug)]
pub struct NegativeCase {
    pub name: String,
    pub items: Vec<Vec<u8>>,
    pub error: crate::Error,
    /// Whether the guest reaches the error: it never reads past the header's `n` leaves, so an
    /// extra item is invisible to it.
    pub guest: bool,
}

/// The round the refusal cases corrupt: seven leaves in blocks of three, so there are blob proofs of two
/// siblings, a leaf at position 2 and a short last block, and several ranges.
pub fn negative_subject() -> Round {
    round(&Spec {
        leaves_per_block: 3,
        blocks_per_range: 2,
        ..Spec::new(7)
    })
}

/// One refused input per refusal path of the cover, built from `round` by corrupting one thing.
/// The round must have at least five leaves, one with a blob proof of two siblings at position 2
/// of its block, and its first block must not be its last.
pub fn negative_cases(round: &Round) -> Vec<NegativeCase> {
    use crate::{Error, LeafError};
    assert!(round.leaves.len() >= 5);
    let n = round.leaves.len();
    let items = round.items();
    let mut cases = Vec::new();
    let mut add = |name: &str, items: Vec<Vec<u8>>, error: Error, guest: bool| {
        cases.push(NegativeCase {
            name: name.to_string(),
            items,
            error,
            guest,
        });
    };
    let leaf_case = |index: usize, mutate: &dyn Fn(&mut Leaf)| {
        let mut leaves = round.leaves.clone();
        mutate(&mut leaves[index]);
        let mut items = items.clone();
        items[1 + index] = leaves[index].encode();
        items
    };
    let at = |index: usize, error: LeafError| Error::Leaf {
        index: index as u64,
        error,
    };
    let with_header = |mutate: &dyn Fn(&mut Header)| {
        let mut header = round.header.clone();
        mutate(&mut header);
        let mut items = items.clone();
        items[0] = header.encode().to_vec();
        items
    };

    // The leaf whose blob path has two siblings and sits at position 2: the third blob.
    let deep = round
        .leaves
        .iter()
        .position(|leaf| leaf.proof.leaf_proof.len() == 2 && leaf.proof.leaf_index == 2)
        .expect("a round with a three-blob block");
    // A leaf alone in its block has an empty blob proof.
    let first = 0;
    let last = n - 1;

    // The header.
    let mut short = items.clone();
    short[0].pop();
    add("header one byte short", short, Error::HeaderLength, true);
    let mut long = items.clone();
    long[0].push(0);
    add("header one byte long", long, Error::HeaderLength, true);
    add(
        "no leaves",
        vec![with_header(&|h| h.n = 0)[0].clone()],
        Error::NoLeaves,
        true,
    );
    let p = crate::FIELD_MODULUS_BE;
    add(
        "root equal to p",
        with_header(&|h| h.root = p),
        Error::RootNotCanonical,
        true,
    );
    add(
        "root above p",
        with_header(&|h| h.root = [0xff; 32]),
        Error::RootNotCanonical,
        true,
    );
    // The root plus p, which is congruent to the right root and would pass a modular comparison.
    let congruent = {
        let mut limbs = limbs_be(&round.header.root);
        let p = limbs_be(&p);
        let mut carry = false;
        for i in (0..4).rev() {
            let (sum, a) = limbs[i].overflowing_add(p[i]);
            let (sum, b) = sum.overflowing_add(u64::from(carry));
            limbs[i] = sum;
            carry = a || b;
        }
        assert!(!carry);
        from_limbs_be(limbs)
    };
    add(
        "root plus p",
        with_header(&|h| h.root = congruent),
        Error::RootNotCanonical,
        true,
    );

    // The tree.
    add(
        "root off by one",
        with_header(&|h| h.root[31] ^= 1),
        Error::RootMismatch,
        true,
    );
    let mut fewer = with_header(&|h| h.n -= 1);
    fewer.pop();
    add(
        "n and the leaves one fewer, root of all",
        fewer,
        Error::RootMismatch,
        true,
    );
    let mut swapped = items.clone();
    swapped.swap(1, 2);
    add("two leaves swapped", swapped, Error::RootMismatch, true);
    add(
        "a commitment changed",
        leaf_case(1, &|l| l.commitment[0] ^= 1),
        Error::RootMismatch,
        true,
    );
    add(
        "a slot changed",
        leaf_case(2, &|l| l.slot[19] ^= 1),
        Error::RootMismatch,
        true,
    );
    add(
        "a parent changed",
        leaf_case(3, &|l| l.parent_plus_one ^= 1),
        Error::RootMismatch,
        true,
    );
    let mut missing = items.clone();
    missing.pop();
    add(
        "last leaf missing",
        missing,
        Error::MissingLeaf { index: last as u64 },
        true,
    );
    add(
        "n one larger than the leaves",
        with_header(&|h| h.n += 1),
        Error::MissingLeaf { index: n as u64 },
        true,
    );
    let mut extra = items.clone();
    extra.push(items[1].clone());
    add("an extra item", extra, Error::TrailingItems, false);

    // The leaves.
    let mut truncated = items.clone();
    truncated[1 + first].pop();
    add(
        "leaf item one byte short",
        truncated,
        at(first, LeafError::ItemLength),
        true,
    );
    let mut padded = items.clone();
    padded[1 + first].push(0);
    add(
        "leaf item one byte long",
        padded,
        at(first, LeafError::ItemLength),
        true,
    );
    add(
        "leaf proof of 33 siblings",
        leaf_case(first, &|l| l.proof.leaf_proof = vec![[1; 32]; 33]),
        at(first, LeafError::ProofTooLong),
        true,
    );
    add(
        "data root proof of 33 siblings",
        leaf_case(first, &|l| l.proof.data_root_proof = vec![[1; 32]; 33]),
        at(first, LeafError::ProofTooLong),
        true,
    );
    add(
        "zero ctHash",
        leaf_case(first, &|l| l.ct_hash = [0; 32]),
        at(first, LeafError::ZeroCtHash),
        true,
    );
    add(
        "parent of 40 bits plus one",
        leaf_case(first, &|l| l.parent_plus_one = 1 << 40),
        at(first, LeafError::ParentTooWide),
        true,
    );
    add(
        "zero blob root",
        leaf_case(first, &|l| l.proof.blob_root = [0; 32]),
        at(first, LeafError::ZeroBlobRoot),
        true,
    );
    add(
        "another ctHash than the one proven",
        leaf_case(first, &|l| l.ct_hash[0] ^= 1),
        at(first, LeafError::BlobPath),
        true,
    );
    add(
        "blob root of another blob",
        leaf_case(first, &|l| l.proof.blob_root[0] ^= 1),
        at(first, LeafError::BlobPath),
        true,
    );
    add(
        "a blob sibling flipped",
        leaf_case(deep, &|l| l.proof.leaf_proof[1][0] ^= 1),
        at(deep, LeafError::BlobPath),
        true,
    );
    add(
        "a blob proof one sibling longer",
        leaf_case(deep, &|l| {
            let tail = *l.proof.leaf_proof.last().unwrap();
            l.proof.leaf_proof.push(tail);
        }),
        at(deep, LeafError::BlobPath),
        true,
    );
    add(
        "a blob proof one sibling shorter",
        leaf_case(deep, &|l| {
            l.proof.leaf_proof.pop();
        }),
        at(deep, LeafError::BlobIndexNotConsumed),
        true,
    );
    add(
        "blob index of 2^len",
        leaf_case(deep, &|l| l.proof.leaf_index |= 1 << 2),
        at(deep, LeafError::BlobIndexNotConsumed),
        true,
    );
    add(
        "blob index above an empty proof",
        leaf_case(first, &|l| {
            l.proof.leaf_proof.clear();
            l.proof.leaf_index = 1;
        }),
        // The proof is cleared, so the path check cannot pass either; the index is checked first.
        at(first, LeafError::BlobIndexNotConsumed),
        true,
    );
    add(
        "data root index of 2^len",
        leaf_case(first, &|l| {
            l.proof.data_root_index = 1 << l.proof.data_root_proof.len()
        }),
        at(first, LeafError::DataRootIndexNotConsumed),
        true,
    );
    add(
        "data root proof one sibling shorter, index of 2^len",
        leaf_case(first, &|l| {
            l.proof.data_root_proof.pop();
            l.proof.data_root_index = 1 << l.proof.data_root_proof.len();
        }),
        at(first, LeafError::DataRootIndexNotConsumed),
        true,
    );
    cases
}

/// Corruptions the guest cannot see because they are not about the input tree: a different data
/// root path or bridge root yields another commitment, which L1 refuses against VectorX. Each
/// case changes leaf 0 and returns the items.
pub fn other_commitment_cases(round: &Round) -> Vec<(String, Vec<Vec<u8>>)> {
    let change = |mutate: &dyn Fn(&mut Leaf)| {
        let mut items = round.items();
        let mut leaf = round.leaves[0].clone();
        mutate(&mut leaf);
        items[1] = leaf.encode();
        items
    };
    vec![
        (
            "bridge root changed".to_string(),
            change(&|l| l.proof.bridge_root[0] ^= 1),
        ),
        (
            "a data root sibling flipped".to_string(),
            change(&|l| l.proof.data_root_proof[3][0] ^= 1),
        ),
        (
            "data root index of another position".to_string(),
            change(&|l| l.proof.data_root_index ^= 1),
        ),
    ]
}
