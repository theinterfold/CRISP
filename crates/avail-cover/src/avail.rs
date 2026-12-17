// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use crate::{AvailProof, Backend, LeafError};

/// The longest Merkle proof accepted. The bridge's trees are far shallower (a blob tree has the
/// blobs of one block, the data-root tree 2,048 leaves); the bound keeps the index arithmetic in
/// a `u64`.
pub const MAX_PROOF_LEN: usize = 32;

/// Verifies that `ct_hash` is in an Avail blob under a data-root commitment, and returns that
/// commitment.
///
/// Bit-exact to `AvailBridgeV1.verifyBlobLeaf` with `Merkle.verify` and `Merkle.verifySha2`
/// (`availproject/contracts`): a bit set in the index puts the sibling on the left, and the index
/// must be zero once the proof is consumed. The commitment is returned, not compared: the L1
/// program checks it against VectorX.
pub fn verify_avail_proof<B: Backend>(
    ct_hash: &[u8; 32],
    proof: &AvailProof,
) -> Result<[u8; 32], LeafError> {
    if proof.leaf_proof.len() > MAX_PROOF_LEN || proof.data_root_proof.len() > MAX_PROOF_LEN {
        return Err(LeafError::ProofTooLong);
    }
    if proof.blob_root == [0; 32] {
        return Err(LeafError::ZeroBlobRoot);
    }

    // The bridge hashes `abi.encode(leaf)`, which for a `bytes32` is the 32 bytes themselves.
    let mut node = B::keccak256(ct_hash);
    let mut index = proof.leaf_index;
    let mut pair = [0u8; 64];
    for sibling in &proof.leaf_proof {
        order(&mut pair, &node, sibling, index);
        node = B::keccak256(&pair);
        index >>= 1;
    }
    if index != 0 {
        return Err(LeafError::BlobIndexNotConsumed);
    }
    if node != proof.blob_root {
        return Err(LeafError::BlobPath);
    }

    pair[..32].copy_from_slice(&proof.blob_root);
    pair[32..].copy_from_slice(&proof.bridge_root);
    let mut node = B::keccak256(&pair);
    let mut index = proof.data_root_index;
    for sibling in &proof.data_root_proof {
        order(&mut pair, &node, sibling, index);
        node = B::sha256(&[&pair]);
        index >>= 1;
    }
    if index != 0 {
        return Err(LeafError::DataRootIndexNotConsumed);
    }
    Ok(node)
}

/// Lays `node` and `sibling` out as the parent hashes them: the sibling goes first when the low
/// bit of `index` is set.
#[inline(always)]
fn order(pair: &mut [u8; 64], node: &[u8; 32], sibling: &[u8; 32], index: u64) {
    if index & 1 == 1 {
        pair[..32].copy_from_slice(sibling);
        pair[32..].copy_from_slice(node);
    } else {
        pair[..32].copy_from_slice(node);
        pair[32..].copy_from_slice(sibling);
    }
}
