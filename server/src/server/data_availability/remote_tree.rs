// SPDX-License-Identifier: LGPL-3.0-only

//! The Poseidon tree over the inputs of a remote round.
//!
//! A leaf is `sha256(keccak256(ct) || commitment || slot (20 bytes) || parentIndexPlusOne (5
//! bytes)) mod p` (`CRISPProgram.inputLeaf`, `hashing.nr`), a node is circom Poseidon over two
//! children, a missing leaf is zero, and the depth is `max(ceil_log2(n), 1)`. The leaf preimages
//! and the root are what an availability proof over a round is built from.

use alloy::primitives::{Address, B256, U256};
use light_poseidon::{Poseidon, PoseidonBytesHasher};
use sha2::{Digest, Sha256};

/// The BN254 scalar field modulus.
const FIELD_MODULUS: U256 = U256::from_limbs([
    0x43e1_f593_f000_0001,
    0x2833_e848_79b9_7091,
    0xb850_45b6_8181_585d,
    0x3064_4e72_e131_a029,
]);

/// The most inputs a round holds (`MAX_INPUTS_PER_ROUND`).
pub(super) const MAX_LEAVES: u64 = 1 << 16;

/// What the L2 contract committed for one input: the preimage of its leaf.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeafPreimage {
    pub ct_hash: B256,
    pub commitment: B256,
    pub slot: Address,
    pub parent_index_plus_one: u64,
}

impl LeafPreimage {
    pub fn leaf(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(self.ct_hash);
        hasher.update(self.commitment);
        hasher.update(self.slot);
        // `uint40`, big-endian.
        hasher.update(&self.parent_index_plus_one.to_be_bytes()[3..]);
        let digest: [u8; 32] = hasher.finalize().into();
        (U256::from_be_bytes(digest) % FIELD_MODULUS).to_be_bytes()
    }
}

/// `ceil(log2(n))`, with `ceil_log2(0) = ceil_log2(1) = 0`.
fn ceil_log2(n: u64) -> usize {
    if n <= 1 {
        0
    } else {
        (u64::BITS - (n - 1).leading_zeros()) as usize
    }
}

/// The depth of the tree over `n` inputs.
pub(super) fn depth(n: u64) -> usize {
    ceil_log2(n).max(1)
}

/// The root of the tree over `leaves`, zero-padded on the right to `2^depth(n)`. A node without a
/// real leaf below it is the zero of its level, so the tree is never padded in memory.
pub(super) fn input_root(leaves: &[[u8; 32]]) -> anyhow::Result<[u8; 32]> {
    let n = leaves.len() as u64;
    anyhow::ensure!(n > 0, "a round with no input has no tree");
    anyhow::ensure!(
        n <= MAX_LEAVES,
        "{n} inputs exceed the {MAX_LEAVES} a round holds"
    );
    let mut hasher = Poseidon::<ark_bn254::Fr>::new_circom(2)
        .map_err(|error| anyhow::anyhow!("could not build the hasher: {error}"))?;
    let mut hash = |left: &[u8; 32], right: &[u8; 32]| {
        hasher
            .hash_bytes_be(&[left, right])
            .map_err(|error| anyhow::anyhow!("Poseidon refused its inputs: {error}"))
    };
    let mut level = leaves.to_vec();
    let mut zero = [0u8; 32];
    for _ in 0..depth(n) {
        level = level
            .chunks(2)
            .map(|pair| hash(&pair[0], pair.get(1).unwrap_or(&zero)))
            .collect::<anyhow::Result<Vec<_>>>()?;
        zero = hash(&zero, &zero)?;
    }
    Ok(level[0])
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::keccak256;

    /// `hash([0, 0])`, the value the host and the mainnet `PoseidonT3` library both produce.
    const ZERO_PAIR: &str = "2098f5fb9e239eab3ceac3f27b81e481dc3124d55ffed523a839ee8446b64864";

    #[test]
    fn depth_follows_the_leaf_count_and_is_at_least_one() {
        let depths: Vec<_> = [1, 2, 3, 4, 5, 128, 129, 65_536]
            .into_iter()
            .map(depth)
            .collect();
        assert_eq!(depths, [1, 1, 2, 2, 3, 7, 8, 16]);
    }

    #[test]
    fn a_single_zero_leaf_roots_at_the_pinned_value() {
        assert_eq!(hex::encode(input_root(&[[0u8; 32]]).unwrap()), ZERO_PAIR);
    }

    #[test]
    fn a_leaf_is_the_sha256_of_the_packed_preimage_below_the_field() {
        // Fixed vector: sha256(0x11*32 || 0x22*32 || 0x33*20 || 0x0000000007) mod p.
        let leaf = LeafPreimage {
            ct_hash: B256::repeat_byte(0x11),
            commitment: B256::repeat_byte(0x22),
            slot: Address::repeat_byte(0x33),
            parent_index_plus_one: 7,
        }
        .leaf();
        let mut packed = vec![0x11; 32];
        packed.extend([0x22; 32]);
        packed.extend([0x33; 20]);
        packed.extend([0, 0, 0, 0, 7]);
        let expected = U256::from_be_slice(&Sha256::digest(&packed)) % FIELD_MODULUS;
        assert_eq!(U256::from_be_bytes(leaf), expected);
        assert!(U256::from_be_bytes(leaf) < FIELD_MODULUS);
    }

    /// The root of a round the contract built from real ciphertexts, rebuilt from the leaf
    /// preimages alone.
    #[test]
    fn the_root_is_the_one_a_contract_produced() {
        for fixture in [
            include_str!("../../../../packages/crisp-contracts/tests/fixtures/input-tree.json"),
            include_str!(
                "../../../../packages/crisp-contracts/tests/fixtures/input-tree-append.json"
            ),
        ] {
            let fixture: serde_json::Value = serde_json::from_str(fixture).unwrap();
            let unhex = |value: &serde_json::Value| {
                hex::decode(value.as_str().unwrap().trim_start_matches("0x")).unwrap()
            };
            let leaves: Vec<_> = fixture["inputs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|input| {
                    let parent = &input["parentIndexPlusOne"];
                    LeafPreimage {
                        ct_hash: keccak256(unhex(&input["encryptedVote"])),
                        commitment: B256::from_slice(&unhex(&input["commitment"])),
                        slot: Address::from_slice(&unhex(&input["slot"])),
                        parent_index_plus_one: parent
                            .as_u64()
                            .or_else(|| parent.as_str().and_then(|text| text.parse().ok()))
                            .unwrap(),
                    }
                    .leaf()
                })
                .collect();
            let root = input_root(&leaves).unwrap();
            assert_eq!(
                U256::from_be_bytes(root),
                U256::from_be_slice(&unhex(&fixture["inputRoot"]))
            );
        }
    }
}
