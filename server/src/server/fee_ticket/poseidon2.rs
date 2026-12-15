// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! Aztec's Poseidon2 over the BN254 scalar field, the hash of Noir's `Poseidon2::hash` and of
//! `poseidon2_hash` in aztec-nr: a sponge of rate 3 and capacity 1 whose initial capacity is the
//! message length shifted left by 64 bits. The permutation is `taceo-poseidon2`'s (the same
//! constants as Barretenberg's); the sponge around it is written here because the crate has none.
//!
//! The issuer needs it for three things the Aztec contract also computes: the hash of a ZKPassport
//! verification key, the parameter commitments of a registration proof, and the storage slots of
//! ZKPassport's registry.

use alloy::primitives::U256;
use ark_bn254_v05::Fr;
use ark_ff_v05::{BigInteger, PrimeField};
use taceo_poseidon2::bn254::t4::permutation_in_place;

/// The order of the BN254 scalar field: every value the Aztec circuits call a `Field` is below it.
pub const FIELD_MODULUS: U256 = U256::from_limbs([
    0x43e1_f593_f000_0001,
    0x2833_e848_79b9_7091,
    0xb850_45b6_8181_585d,
    0x3064_4e72_e131_a029,
]);

/// The sponge rate: state words that absorb input. The fourth word is the capacity.
const RATE: usize = 3;

fn to_field(value: U256) -> Fr {
    Fr::from_be_bytes_mod_order(&value.to_be_bytes::<32>())
}

fn from_field(value: Fr) -> U256 {
    U256::from_be_slice(&value.into_bigint().to_bytes_be())
}

/// `Poseidon2::hash(inputs, inputs.len())` of Noir. Inputs are field elements: a value at or above
/// `FIELD_MODULUS` is reduced, so callers check range first where it matters.
pub fn hash(inputs: &[U256]) -> U256 {
    let mut state = [Fr::from(0u64); 4];
    // The message length goes into the capacity word, times 2^64.
    state[RATE] = Fr::from(inputs.len() as u64) * Fr::from(1u128 << 64);
    for chunk in inputs.chunks(RATE) {
        for (word, input) in state.iter_mut().zip(chunk) {
            *word += to_field(*input);
        }
        permutation_in_place(&mut state);
    }
    // One permutation per chunk of three, the last one included whether or not it is full (Noir's
    // cache is duplexed when a fourth element arrives or when it is squeezed). An empty message
    // permutes the initial state once.
    if inputs.is_empty() {
        permutation_in_place(&mut state);
    }
    from_field(state[0])
}

/// `poseidon2_hash_with_separator` of aztec-nr: the separator is the first element of the message.
pub fn hash_with_separator(inputs: &[U256], separator: u32) -> U256 {
    let mut message = Vec::with_capacity(inputs.len() + 1);
    message.push(U256::from(separator));
    message.extend_from_slice(inputs);
    hash(&message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::uint;

    /// Values of `poseidon2Hash` and `poseidon2HashWithSeparator` of `@aztec-labs/foundation`.
    #[test]
    fn it_matches_the_aztec_typescript_hash() {
        assert_eq!(
            hash(&[U256::from(1), U256::from(2), U256::from(3), U256::from(4)]),
            uint!(0x130bf204a32cac1f0ace56c78b731aa3809f06df2731ebcf6b3464a15788b1b9_U256)
        );
        // A message of exactly one rate's length: the squeeze permutes an empty cache.
        assert_eq!(
            hash_with_separator(&[U256::from(9), U256::from(1)], 4_015_149_901),
            uint!(0x26e8ccebee35072c040209eddd4291f824e264335d0469b4f73b777e201aab5b_U256)
        );
    }

    #[test]
    fn the_modulus_is_the_bn254_scalar_field_order() {
        assert_eq!(
            FIELD_MODULUS,
            uint!(
                21888242871839275222246405745257275088548364400416034343698204186575808495617_U256
            )
        );
    }
}
