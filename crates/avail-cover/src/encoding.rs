// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! The guest's input items. Hand-written fixed layouts, little-endian integers, no serde: the
//! host and the guest decode the same bytes and cannot drift through a derive.
//!
//! ```text
//! header: chain_id u64 | program [u8;20] | e3_id [u8;32] | n u64 | root [u8;32]
//! leaf:   ct_hash [u8;32] | commitment [u8;32] | slot [u8;20] | parent_plus_one u64
//!         | blob_root [u8;32] | bridge_root [u8;32]
//!         | leaf_index u64 | leaf_proof_len u8 | leaf_proof [32 * len]
//!         | data_root_index u64 | data_root_proof_len u8 | data_root_proof [32 * len]
//! ```
//! `e3_id` and `root` are the big-endian words L1 puts in the journal.

use crate::{Error, LeafError, MAX_PROOF_LEN};
use alloc::vec::Vec;

/// Bytes of the header item.
pub const HEADER_LEN: usize = 8 + 20 + 32 + 8 + 32;

/// The public inputs: what L1 re-derives from chain state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub chain_id: u64,
    pub program: [u8; 20],
    pub e3_id: [u8; 32],
    /// The number of leaves, `Round.numInputs`.
    pub n: u64,
    /// The input root, `Round.inputRoot`, big-endian.
    pub root: [u8; 32],
}

/// One bridge proof: the response of `bridge-api.avail.so/v1/proof` that this crate needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvailProof {
    pub blob_root: [u8; 32],
    pub bridge_root: [u8; 32],
    pub leaf_index: u64,
    pub leaf_proof: Vec<[u8; 32]>,
    pub data_root_index: u64,
    pub data_root_proof: Vec<[u8; 32]>,
}

/// One leaf of the input tree with the proof that its ciphertext hash is on Avail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Leaf {
    pub ct_hash: [u8; 32],
    pub commitment: [u8; 32],
    pub slot: [u8; 20],
    pub parent_plus_one: u64,
    pub proof: AvailProof,
}

impl Header {
    pub fn decode(item: &[u8]) -> Result<Self, Error> {
        if item.len() != HEADER_LEN {
            return Err(Error::HeaderLength);
        }
        let mut cursor = Cursor(item);
        Ok(Self {
            chain_id: cursor.u64().ok_or(Error::HeaderLength)?,
            program: cursor.array().ok_or(Error::HeaderLength)?,
            e3_id: cursor.array().ok_or(Error::HeaderLength)?,
            n: cursor.u64().ok_or(Error::HeaderLength)?,
            root: cursor.array().ok_or(Error::HeaderLength)?,
        })
    }

    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[..8].copy_from_slice(&self.chain_id.to_le_bytes());
        out[8..28].copy_from_slice(&self.program);
        out[28..60].copy_from_slice(&self.e3_id);
        out[60..68].copy_from_slice(&self.n.to_le_bytes());
        out[68..].copy_from_slice(&self.root);
        out
    }
}

impl Leaf {
    /// Decodes one leaf item. The item must be exactly as long as its length fields say.
    pub fn decode(item: &[u8]) -> Result<Self, LeafError> {
        let mut cursor = Cursor(item);
        let ct_hash = cursor.array().ok_or(LeafError::ItemLength)?;
        let commitment = cursor.array().ok_or(LeafError::ItemLength)?;
        let slot = cursor.array().ok_or(LeafError::ItemLength)?;
        let parent_plus_one = cursor.u64().ok_or(LeafError::ItemLength)?;
        let blob_root = cursor.array().ok_or(LeafError::ItemLength)?;
        let bridge_root = cursor.array().ok_or(LeafError::ItemLength)?;
        let leaf_index = cursor.u64().ok_or(LeafError::ItemLength)?;
        let leaf_proof = cursor.proof()?;
        let data_root_index = cursor.u64().ok_or(LeafError::ItemLength)?;
        let data_root_proof = cursor.proof()?;
        if !cursor.0.is_empty() {
            return Err(LeafError::ItemLength);
        }
        Ok(Self {
            ct_hash,
            commitment,
            slot,
            parent_plus_one,
            proof: AvailProof {
                blob_root,
                bridge_root,
                leaf_index,
                leaf_proof,
                data_root_index,
                data_root_proof,
            },
        })
    }

    /// The item [`Leaf::decode`] reads. Proofs longer than 255 siblings cannot be encoded, and
    /// are refused by the guest anyway.
    pub fn encode(&self) -> Vec<u8> {
        let proof = &self.proof;
        let mut out = Vec::with_capacity(
            32 * 4 + 20 + 8 * 3 + 2 + 32 * (proof.leaf_proof.len() + proof.data_root_proof.len()),
        );
        out.extend_from_slice(&self.ct_hash);
        out.extend_from_slice(&self.commitment);
        out.extend_from_slice(&self.slot);
        out.extend_from_slice(&self.parent_plus_one.to_le_bytes());
        out.extend_from_slice(&proof.blob_root);
        out.extend_from_slice(&proof.bridge_root);
        out.extend_from_slice(&proof.leaf_index.to_le_bytes());
        push_proof(&mut out, &proof.leaf_proof);
        out.extend_from_slice(&proof.data_root_index.to_le_bytes());
        push_proof(&mut out, &proof.data_root_proof);
        out
    }
}

fn push_proof(out: &mut Vec<u8>, proof: &[[u8; 32]]) {
    out.push(u8::try_from(proof.len()).expect("a proof has at most 255 siblings"));
    for sibling in proof {
        out.extend_from_slice(sibling);
    }
}

struct Cursor<'a>(&'a [u8]);

impl Cursor<'_> {
    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (head, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(*head)
    }

    fn u64(&mut self) -> Option<u64> {
        self.array().map(u64::from_le_bytes)
    }

    fn proof(&mut self) -> Result<Vec<[u8; 32]>, LeafError> {
        let [len] = self.array::<1>().ok_or(LeafError::ItemLength)?;
        let len = usize::from(len);
        if len > MAX_PROOF_LEN {
            return Err(LeafError::ProofTooLong);
        }
        let mut proof = Vec::with_capacity(len);
        for _ in 0..len {
            proof.push(self.array().ok_or(LeafError::ItemLength)?);
        }
        Ok(proof)
    }
}
