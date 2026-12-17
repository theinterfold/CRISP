// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! Bridge proofs generated and checked by the bridge's own Solidity `Merkle` library
//! (`tests/forge/GenerateVectors.t.sol` produced `tests/data/forge-merkle.json`): blocks of 1 to 9
//! blobs under blob trees padded to a power of two (odd and even leaf indices, proofs of 0 to 4
//! siblings), in ranges of 1, 3 and 8 blocks under a data-root tree of depth 11.

mod common;

use avail_cover::{verify_avail_proof, AvailProof, Backend, LeafError};
use common::*;
use serde_json::Value;

struct Vector {
    name: String,
    ct_hash: [u8; 32],
    proof: AvailProof,
    commitment: [u8; 32],
}

fn vectors() -> Vec<Vector> {
    let file: Value =
        serde_json::from_slice(&std::fs::read(data("forge-merkle.json")).unwrap()).unwrap();
    let list = |value: &Value| -> Vec<[u8; 32]> {
        value
            .as_array()
            .unwrap()
            .iter()
            .map(|item| unhex(item.as_str().unwrap()))
            .collect()
    };
    file.as_array()
        .unwrap()
        .iter()
        .map(|entry| Vector {
            name: entry["name"].as_str().unwrap().to_string(),
            ct_hash: unhex(entry["leaf"].as_str().unwrap()),
            proof: AvailProof {
                blob_root: unhex(entry["blobRoot"].as_str().unwrap()),
                bridge_root: unhex(entry["bridgeRoot"].as_str().unwrap()),
                leaf_index: entry["leafIndex"].as_u64().unwrap(),
                leaf_proof: list(&entry["leafProof"]),
                data_root_index: entry["dataRootIndex"].as_u64().unwrap(),
                data_root_proof: list(&entry["dataRootProof"]),
            },
            commitment: unhex(entry["dataRootCommitment"].as_str().unwrap()),
        })
        .collect()
}

fn the_bridges_library_and_the_guest_logic_agree<B: Backend>(_make: impl Fn() -> B) {
    let vectors = vectors();
    assert!(vectors.len() >= 100);
    let (mut odd, mut even, mut max_depth) = (false, false, 0);
    for vector in &vectors {
        let commitment = verify_avail_proof::<B>(&vector.ct_hash, &vector.proof)
            .unwrap_or_else(|error| panic!("{}: {error}", vector.name));
        assert_eq!(commitment, vector.commitment, "{}", vector.name);
        odd |= vector.proof.leaf_index % 2 == 1;
        even |= vector.proof.leaf_index % 2 == 0;
        max_depth = max_depth.max(vector.proof.leaf_proof.len());
    }
    assert!(odd && even);
    assert_eq!(max_depth, 4);
}
backends!(forge_vectors, the_bridges_library_and_the_guest_logic_agree);

/// What the library refuses, the guest logic refuses: every single-field corruption of every vector
/// is rejected (an error) or yields another commitment, never the vector's.
fn corruptions_never_reproduce_the_commitment<B: Backend>(_make: impl Fn() -> B) {
    for vector in vectors() {
        let mut variants: Vec<(String, [u8; 32], AvailProof)> = Vec::new();
        let mut with = |name: &str, ct: [u8; 32], proof: AvailProof| {
            variants.push((name.to_string(), ct, proof));
        };
        let mut ct = vector.ct_hash;
        ct[31] ^= 1;
        with("ctHash", ct, vector.proof.clone());
        let mut p = vector.proof.clone();
        p.bridge_root[0] ^= 1;
        with("bridge root", vector.ct_hash, p);
        let mut p = vector.proof.clone();
        p.leaf_index ^= 1;
        with("leaf index", vector.ct_hash, p);
        let mut p = vector.proof.clone();
        p.data_root_index ^= 1;
        with("data root index", vector.ct_hash, p);
        for i in 0..vector.proof.leaf_proof.len() {
            let mut p = vector.proof.clone();
            p.leaf_proof[i][5] ^= 1;
            with("blob sibling", vector.ct_hash, p);
        }
        for i in 0..vector.proof.data_root_proof.len() {
            let mut p = vector.proof.clone();
            p.data_root_proof[i][5] ^= 1;
            with("data root sibling", vector.ct_hash, p);
        }
        for (name, ct, proof) in variants {
            match verify_avail_proof::<B>(&ct, &proof) {
                Ok(commitment) => {
                    assert_ne!(commitment, vector.commitment, "{}: {name}", vector.name)
                }
                Err(error) => assert!(
                    matches!(error, LeafError::BlobPath | LeafError::BlobIndexNotConsumed),
                    "{}: {name}: {error}",
                    vector.name
                ),
            }
        }
    }
}
backends!(
    forge_corruptions,
    corruptions_never_reproduce_the_commitment
);
