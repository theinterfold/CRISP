// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use crate::{Backend, Cover, Header};
use alloc::vec::Vec;

/// Bytes of the journal: nine 32-byte words.
pub const JOURNAL_LEN: usize = 9 * 32;

/// `keccak256("CRISP_AVAIL_COVER_V1")`, word 0: it separates this journal from the compute
/// guest's, whose first word is a chain id.
pub const DOMAIN: [u8; 32] = [
    0x0d, 0xe3, 0xbd, 0xfe, 0xad, 0x42, 0x53, 0x0e, 0xfb, 0xc2, 0xb0, 0x70, 0xca, 0x32, 0xa1, 0x56,
    0xf7, 0x6b, 0xba, 0x3d, 0x9d, 0xb0, 0x31, 0x03, 0x8c, 0x91, 0xd7, 0xa5, 0xd7, 0x31, 0xad, 0x9f,
];

/// `keccak256(commitment_1 || ... || commitment_m)`, what L1 recomputes from the ranges it was
/// given.
pub fn ranges_digest<B: Backend>(commitments: &[[u8; 32]]) -> [u8; 32] {
    let mut packed = Vec::with_capacity(32 * commitments.len());
    for commitment in commitments {
        packed.extend_from_slice(commitment);
    }
    B::keccak256(&packed)
}

/// The nine words, ABI-encoded as `AvailCover.journal` encodes them:
/// `DOMAIN, chainId, program, e3Id, n, root, rangesDigest, m, 0`.
///
/// The root word is the header's bytes, which [`crate::cover`] has checked the leaves hash to.
pub fn journal<B: Backend>(header: &Header, cover: &Cover) -> [u8; JOURNAL_LEN] {
    let mut out = [0u8; JOURNAL_LEN];
    out[..32].copy_from_slice(&DOMAIN);
    out[56..64].copy_from_slice(&header.chain_id.to_be_bytes());
    out[96 - 20..96].copy_from_slice(&header.program);
    out[96..128].copy_from_slice(&header.e3_id);
    out[128 + 24..160].copy_from_slice(&header.n.to_be_bytes());
    out[160..192].copy_from_slice(&header.root);
    out[192..224].copy_from_slice(&ranges_digest::<B>(&cover.commitments));
    out[224 + 24..256].copy_from_slice(&(cover.commitments.len() as u64).to_be_bytes());
    out
}
