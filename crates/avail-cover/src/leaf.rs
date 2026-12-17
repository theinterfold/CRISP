// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use crate::{Backend, LeafError};

/// The BN254 scalar field modulus, big-endian.
pub const FIELD_MODULUS_BE: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];

/// The modulus as big-endian 64-bit limbs.
const P: [u64; 4] = [
    0x3064_4e72_e131_a029,
    0xb850_45b6_8181_585d,
    0x2833_e848_79b9_7091,
    0x43e1_f593_f000_0001,
];

/// `digest mod p` as canonical big-endian bytes, by conditional subtraction.
///
/// A 256-bit value is below `6p`, so five subtractions of `p` suffice; the result is then
/// below `p` by construction. Done on bytes, not in the field, so that the value that enters the
/// field is canonical by explicit reduction and not by trusting the field's arithmetic.
pub fn reduce_digest(digest: &[u8; 32]) -> [u8; 32] {
    let mut value = [0u64; 4];
    for (limb, chunk) in value.iter_mut().zip(digest.chunks_exact(8)) {
        *limb = u64::from_be_bytes(chunk.try_into().unwrap());
    }
    for _ in 0..5 {
        if !is_below(&value) {
            subtract_modulus(&mut value);
        }
    }
    debug_assert!(is_below(&value));
    let mut out = [0u8; 32];
    for (chunk, limb) in out.chunks_exact_mut(8).zip(value) {
        chunk.copy_from_slice(&limb.to_be_bytes());
    }
    out
}

fn is_below(value: &[u64; 4]) -> bool {
    for (limb, modulus) in value.iter().zip(P) {
        if *limb != modulus {
            return *limb < modulus;
        }
    }
    false
}

fn subtract_modulus(value: &mut [u64; 4]) {
    let mut borrow = false;
    for i in (0..4).rev() {
        let (difference, first) = value[i].overflowing_sub(P[i]);
        let (difference, second) = difference.overflowing_sub(u64::from(borrow));
        value[i] = difference;
        borrow = first || second;
    }
}

/// `sha256(ct_hash || commitment || slot || parent_plus_one as 5 big-endian bytes) mod p`, the
/// leaf `CRISPProgram.inputLeaf` inserts, as canonical big-endian bytes.
///
/// `parent_plus_one` must fit 40 bits.
pub fn leaf_digest<B: Backend>(
    ct_hash: &[u8; 32],
    commitment: &[u8; 32],
    slot: &[u8; 20],
    parent_plus_one: u64,
) -> Result<[u8; 32], LeafError> {
    if parent_plus_one >> 40 != 0 {
        return Err(LeafError::ParentTooWide);
    }
    let parent = parent_plus_one.to_be_bytes();
    Ok(reduce_digest(&B::sha256(&[
        ct_hash,
        commitment,
        slot,
        &parent[3..],
    ])))
}
