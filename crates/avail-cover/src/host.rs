// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use crate::Backend;
use ark_bn254::Fr;
use ark_ff::{BigInt, PrimeField};
use light_poseidon::{Poseidon, PoseidonHasher};
use sha2::{Digest, Sha256};
use sha3::Keccak256;

/// The host backend: `sha2`, `sha3` and `light-poseidon`, the implementations the server's
/// `MerkleTreeBuilder` uses.
pub struct Host {
    poseidon: Poseidon<Fr>,
}

impl Host {
    pub fn new() -> Self {
        Self {
            poseidon: Poseidon::<Fr>::new_circom(2).expect("circom Poseidon(2) parameters"),
        }
    }
}

impl Default for Host {
    fn default() -> Self {
        Self::new()
    }
}

impl Backend for Host {
    type Field = Fr;

    fn sha256(parts: &[&[u8]]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        for part in parts {
            hasher.update(part);
        }
        hasher.finalize().into()
    }

    fn keccak256(data: &[u8]) -> [u8; 32] {
        Keccak256::digest(data).into()
    }

    fn zero(&self) -> Fr {
        Fr::from(0u64)
    }

    fn field_from_be(&self, bytes: &[u8; 32]) -> Option<Fr> {
        let mut limbs = [0u64; 4];
        for (limb, chunk) in limbs.iter_mut().rev().zip(bytes.chunks_exact(8)) {
            *limb = u64::from_be_bytes(chunk.try_into().unwrap());
        }
        Fr::from_bigint(BigInt::new(limbs))
    }

    fn hash2(&mut self, left: &Fr, right: &Fr) -> Fr {
        self.poseidon
            .hash(&[*left, *right])
            .expect("two inputs for Poseidon(2)")
    }

    fn eq(&self, a: &Fr, b: &Fr) -> bool {
        a == b
    }
}
