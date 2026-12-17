// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

#![allow(dead_code, unused_imports)]

use avail_cover::synthetic::{fixture_preimage, naive_root};
use avail_cover::{leaf_digest, AvailProof, Header, Leaf};
use serde_json::Value;
use std::path::PathBuf;

#[cfg(feature = "openvm")]
pub use avail_cover::Accelerated;
pub use avail_cover::Host;

/// Runs `$body(make_backend)` once per backend: always the host, and the accelerated one when the
/// `openvm` feature is on (natively it computes with big integers, so this checks the algorithm
/// and constants; the guest run checks the instructions).
#[macro_export]
macro_rules! backends {
    ($name:ident, $body:ident) => {
        mod $name {
            use super::*;

            #[test]
            fn host() {
                $body(Host::new)
            }

            #[cfg(feature = "openvm")]
            #[test]
            fn accelerated() {
                $body(|| Accelerated)
            }
        }
    };
}

pub fn data(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data")
        .join(path)
}

pub fn unhex<const N: usize>(value: &str) -> [u8; N] {
    hex::decode(value.trim_start_matches("0x"))
        .expect("hex")
        .try_into()
        .expect("fixed length")
}

/// One real response of the bridge API, `bridge-api.avail.so/v1/proof/<chain>`.
pub struct RealProof {
    pub name: String,
    /// The Avail network it came from: `mainnet` or `turing`.
    pub network: String,
    pub ct_hash: [u8; 32],
    pub proof: AvailProof,
    pub data_root: [u8; 32],
    /// The commitment the bridge reports (equal to VectorX's `dataRootCommitments(rangeHash)`).
    pub commitment: [u8; 32],
    pub range_hash: [u8; 32],
}

pub fn real_proofs() -> Vec<RealProof> {
    let mut files: Vec<_> = std::fs::read_dir(data("avail"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    files.sort();
    files
        .into_iter()
        .map(|path| {
            let json: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            let word = |key: &str| unhex::<32>(json[key].as_str().unwrap());
            let list = |key: &str| -> Vec<[u8; 32]> {
                json[key]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| unhex(v.as_str().unwrap()))
                    .collect()
            };
            let name = path.file_stem().unwrap().to_string_lossy().to_string();
            RealProof {
                network: name.split('-').next().unwrap().to_string(),
                name,
                ct_hash: word("leaf"),
                proof: AvailProof {
                    blob_root: word("blobRoot"),
                    bridge_root: word("bridgeRoot"),
                    leaf_index: json["leafIndex"].as_u64().unwrap(),
                    leaf_proof: list("leafProof"),
                    data_root_index: json["dataRootIndex"].as_u64().unwrap(),
                    data_root_proof: list("dataRootProof"),
                },
                data_root: word("dataRoot"),
                commitment: word("dataRootCommitment"),
                range_hash: word("rangeHash"),
            }
        })
        .collect()
}

/// A round whose leaves carry the real proofs: the ciphertext hashes are the real ones, the other
/// preimage fields are the contract tests' fixtures.
pub fn round_over(selection: &[usize]) -> (Header, Vec<Vec<u8>>) {
    let proofs = real_proofs();
    let leaves: Vec<Leaf> = selection
        .iter()
        .enumerate()
        .map(|(index, &which)| {
            let real = &proofs[which];
            let (_, commitment, slot, parent_plus_one) = fixture_preimage(index as u64);
            Leaf {
                ct_hash: real.ct_hash,
                commitment,
                slot,
                parent_plus_one,
                proof: real.proof.clone(),
            }
        })
        .collect();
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
    let header = Header {
        chain_id: 1,
        program: [0x22; 20],
        e3_id: [0x33; 32],
        n: leaves.len() as u64,
        root: naive_root(&digests),
    };
    let mut items = vec![header.encode().to_vec()];
    items.extend(leaves.iter().map(Leaf::encode));
    (header, items)
}

pub fn index_of(name: &str) -> usize {
    real_proofs()
        .iter()
        .position(|real| real.name == name)
        .unwrap_or_else(|| panic!("no vector {name}"))
}
