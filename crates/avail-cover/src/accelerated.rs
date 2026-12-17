// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! The guest backend: OpenVM's SHA-256 and Keccak-256 extensions and its modular-arithmetic
//! extension for the BN254 scalar field.
//!
//! The binary must configure the modulus below (`[app_vm_config.modular]` in `openvm.toml`) and
//! call `openvm::init!()`; this crate only declares it. Natively the same code runs on big
//! integers, which is how the host tests exercise the algorithm and its constants.

use crate::poseidon_t3_constants::{ARK, FULL_ROUNDS, MDS, PARTIAL_ROUNDS, WIDTH};
use crate::{Backend, FIELD_MODULUS_BE};
use openvm_algebra_guest::{moduli_macros::moduli_declare, IntMod};

#[cfg(not(target_os = "zkvm"))]
use openvm_sha2::Digest;
use openvm_sha2::Sha256;

moduli_declare! {
    Bn254Fr { modulus = "21888242871839275222246405745257275088548364400416034343698204186575808495617" }
}

const ROUNDS: usize = FULL_ROUNDS + PARTIAL_ROUNDS;

/// A canonical constant as an element, evaluated at compile time into read-only data.
const fn element(limbs: [u64; 4]) -> Bn254Fr {
    let mut bytes = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        bytes[i] = (limbs[i / 8] >> (8 * (i % 8))) as u8;
        i += 1;
    }
    Bn254Fr::from_const_bytes(bytes)
}

static ROUND_CONSTANTS: [Bn254Fr; ROUNDS * WIDTH] = {
    let mut out = [const { Bn254Fr::ZERO }; ROUNDS * WIDTH];
    let mut i = 0;
    while i < ROUNDS * WIDTH {
        out[i] = element(ARK[i]);
        i += 1;
    }
    out
};

static MDS_MATRIX: [[Bn254Fr; WIDTH]; WIDTH] = {
    let mut out = [const { [const { Bn254Fr::ZERO }; WIDTH] }; WIDTH];
    let mut i = 0;
    while i < WIDTH {
        let mut j = 0;
        while j < WIDTH {
            out[i][j] = element(MDS[i][j]);
            j += 1;
        }
        i += 1;
    }
    out
};

/// OpenVM's accelerated hashes and BN254 arithmetic.
#[derive(Clone, Copy, Debug, Default)]
pub struct Accelerated;

#[inline(always)]
fn sbox(x: &Bn254Fr) -> Bn254Fr {
    let square = x.square();
    &square.square() * x
}

impl Backend for Accelerated {
    type Field = Bn254Fr;

    fn sha256(parts: &[&[u8]]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        for part in parts {
            hasher.update(part);
        }
        hasher.finalize().into()
    }

    fn keccak256(data: &[u8]) -> [u8; 32] {
        openvm_keccak256::keccak256(data)
    }

    fn zero(&self) -> Bn254Fr {
        Bn254Fr::ZERO
    }

    fn field_from_be(&self, bytes: &[u8; 32]) -> Option<Bn254Fr> {
        // `from_be_bytes` refuses a value that is not below the modulus.
        Bn254Fr::from_be_bytes(bytes)
    }

    fn hash2(&mut self, left: &Bn254Fr, right: &Bn254Fr) -> Bn254Fr {
        let mut state = [Bn254Fr::ZERO, left.clone(), right.clone()];
        for round in 0..ROUNDS {
            for (word, constant) in state
                .iter_mut()
                .zip(&ROUND_CONSTANTS[round * WIDTH..(round + 1) * WIDTH])
            {
                *word += constant;
            }
            if !(FULL_ROUNDS / 2..FULL_ROUNDS / 2 + PARTIAL_ROUNDS).contains(&round) {
                for word in &mut state {
                    *word = sbox(word);
                }
            } else {
                state[0] = sbox(&state[0]);
            }
            state = [
                mix(&state, &MDS_MATRIX[0]),
                mix(&state, &MDS_MATRIX[1]),
                mix(&state, &MDS_MATRIX[2]),
            ];
        }
        let [out, _, _] = state;
        out
    }

    fn eq(&self, a: &Bn254Fr, b: &Bn254Fr) -> bool {
        a == b
    }
}

#[inline(always)]
fn mix(state: &[Bn254Fr; WIDTH], row: &[Bn254Fr; WIDTH]) -> Bn254Fr {
    let mut sum = &state[0] * &row[0];
    sum += &(&state[1] * &row[1]);
    sum += &(&state[2] * &row[2]);
    sum
}

// The declared modulus is the one in `FIELD_MODULUS_BE`, which the host tests compare to
// `ark_bn254::Fr`'s; this keeps the two spellings in the source from drifting apart.
const _: () = {
    let modulus = <Bn254Fr as IntMod>::MODULUS;
    let mut i = 0;
    while i < 32 {
        assert!(modulus[i] == FIELD_MODULUS_BE[31 - i]);
        i += 1;
    }
};
