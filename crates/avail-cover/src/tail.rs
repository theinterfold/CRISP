// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

/// The cover part of a compute proof: `abi.encode(bytes seal, Range[] ranges)` for
/// `struct Range { bytes32 rangeHash; bytes32 commitment; }`, which `AvailCover.decode` reads after
/// the ABI tuple of the compute guest's proof. `ranges` are `(rangeHash, commitment)` pairs,
/// strictly ascending by commitment.
pub fn abi_encode_tail(seal: &[u8], ranges: &[([u8; 32], [u8; 32])]) -> Vec<u8> {
    let padded = seal.len().div_ceil(32) * 32;
    let mut out = Vec::with_capacity(32 * (4 + 2 * ranges.len()) + padded);
    word(&mut out, 0x40);
    word(&mut out, 0x40 + 32 + padded as u64);
    word(&mut out, seal.len() as u64);
    out.extend_from_slice(seal);
    out.resize(out.len() + padded - seal.len(), 0);
    word(&mut out, ranges.len() as u64);
    for (range_hash, commitment) in ranges {
        out.extend_from_slice(range_hash);
        out.extend_from_slice(commitment);
    }
    out
}

fn word(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&[0; 24]);
    out.extend_from_slice(&value.to_be_bytes());
}
