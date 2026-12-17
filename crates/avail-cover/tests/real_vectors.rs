// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! Real responses of the Avail bridge API (`tests/data/avail`): two single-blob blocks of Avail
//! mainnet, and Avail Turing blocks with two and three blobs (leaf proofs of one and two siblings,
//! blob trees padded to four leaves). Each response's commitment equals the one VectorX held for
//! its range when it was fetched.

mod common;

use avail_cover::{cover_items, verify_avail_proof, Backend};
use common::*;

fn proofs_reproduce_the_bridges_commitment<B: Backend>(_make: impl Fn() -> B) {
    let proofs = real_proofs();
    assert_eq!(proofs.len(), 10);
    for real in &proofs {
        let commitment = verify_avail_proof::<B>(&real.ct_hash, &real.proof)
            .unwrap_or_else(|error| panic!("{}: {error}", real.name));
        assert_eq!(commitment, real.commitment, "{}", real.name);
        // The data root the response reports is the one the guest derives.
        let mut buffer = [0u8; 64];
        buffer[..32].copy_from_slice(&real.proof.blob_root);
        buffer[32..].copy_from_slice(&real.proof.bridge_root);
        assert_eq!(B::keccak256(&buffer), real.data_root, "{}", real.name);
    }
}
backends!(
    proofs_reproduce_the_commitment,
    proofs_reproduce_the_bridges_commitment
);

#[test]
fn the_set_has_three_blob_blocks_and_both_networks() {
    let proofs = real_proofs();
    let three_blob: Vec<_> = proofs
        .iter()
        .filter(|real| real.proof.leaf_proof.len() == 2)
        .collect();
    // Two blocks of three blobs, leaf indices 0, 1 and 2 in each.
    assert_eq!(three_blob.len(), 6);
    for index in 0..3 {
        assert_eq!(
            three_blob
                .iter()
                .filter(|real| real.proof.leaf_index == index)
                .count(),
            2
        );
    }
    assert!(proofs.iter().any(|real| real.network == "mainnet"));
    assert!(proofs.iter().any(|real| real.network == "turing"));
    // Mainnet blocks hold a single blob, whose blob root is the hash of the leaf.
    for real in proofs.iter().filter(|real| real.network == "mainnet") {
        assert!(real.proof.leaf_proof.is_empty());
        assert_eq!(real.proof.blob_root, Host::keccak256(&real.ct_hash));
    }
}

fn commitments_of_real_rounds<B: Backend>(make: impl Fn() -> B) {
    let mainnet = [
        index_of("mainnet-block3864038-ext1"),
        index_of("mainnet-block3864263-ext2"),
    ];
    let three_blob: Vec<usize> = real_proofs()
        .iter()
        .enumerate()
        .filter(|(_, real)| real.proof.leaf_proof.len() == 2)
        .map(|(index, _)| index)
        .collect();
    let two_blob: Vec<usize> = real_proofs()
        .iter()
        .enumerate()
        .filter(|(_, real)| real.proof.leaf_proof.len() == 1)
        .map(|(index, _)| index)
        .collect();
    let commitment = |index: usize| real_proofs()[index].commitment;

    // Two mainnet blocks in one range: one commitment.
    let (_, items) = round_over(&mainnet);
    let (_, cover) = cover_items(make(), &items).unwrap();
    assert_eq!(cover.commitments, vec![commitment(mainnet[0])]);

    // Six three-blob leaves of two blocks in one range.
    let (_, items) = round_over(&three_blob);
    let (_, cover) = cover_items(make(), &items).unwrap();
    assert_eq!(cover.commitments, vec![commitment(three_blob[0])]);

    // Everything: three ranges, ascending whatever the order of the leaves.
    let mut all: Vec<usize> = (0..real_proofs().len()).collect();
    let mut expected: Vec<[u8; 32]> = [mainnet[0], three_blob[0], two_blob[0]]
        .into_iter()
        .map(commitment)
        .collect();
    expected.sort_unstable();
    for _ in 0..2 {
        let (_, items) = round_over(&all);
        let (_, cover) = cover_items(make(), &items).unwrap();
        assert_eq!(cover.commitments, expected);
        all.reverse();
    }
}
backends!(real_rounds, commitments_of_real_rounds);
