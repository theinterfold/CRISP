// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! The cover of rounds that are valid by construction, and the agreement of the input root with
//! the implementations the rest of the system uses: `MerkleTreeBuilder` through
//! `ComputeInput::process` (what `rebuild_input_root` in the server runs), and the roots real
//! `CRISPProgram` contracts produced.

mod common;

#[cfg(feature = "openvm")]
use avail_cover::journal;
use avail_cover::synthetic::{round, Spec};
use avail_cover::{
    cover, cover_items, ranges_digest, Backend, CoverBuilder, Header, Leaf, LeafError,
};
use common::*;
use e3_compute_provider::policy::all_inputs;
use e3_compute_provider::{ComputeInput, FHEInputs, InputPolicy, PublishedData};
use e3_fhe_params::{build_pair_for_preset, encode_bfv_params, BfvPreset};

fn shapes() -> Vec<Spec> {
    let mut specs = Vec::new();
    for n in [1u64, 2, 3, 5, 8, 9, 17, 20, 129, 200] {
        for (leaves_per_block, blocks_per_range) in [(1, 64), (3, 2), (5, 1000), (2, 1)] {
            specs.push(Spec {
                leaves_per_block,
                blocks_per_range,
                seed: n,
                ..Spec::new(n)
            });
        }
    }
    specs
}

fn valid_rounds_have_the_expected_cover<B: Backend>(make: impl Fn() -> B) {
    for spec in shapes() {
        let round = round(&spec);
        let items = round.items();
        let (header, cover) = cover_items(make(), &items)
            .unwrap_or_else(|error| panic!("n = {}, {spec:?}: {error}", spec.n));
        assert_eq!(header, round.header);
        assert_eq!(cover.commitments, round.commitments, "{spec:?}");
        assert_eq!(cover.root, round.header.root);
    }
}
backends!(valid_rounds, valid_rounds_have_the_expected_cover);

#[cfg(feature = "openvm")]
#[test]
fn the_backends_produce_the_same_journal() {
    for spec in shapes() {
        let items = round(&spec).items();
        let (header, host) = cover_items(Host::new(), &items).unwrap();
        let (_, accelerated) = cover_items(Accelerated, &items).unwrap();
        assert_eq!(host, accelerated);
        assert_eq!(
            journal::<Host>(&header, &host),
            journal::<Accelerated>(&header, &accelerated)
        );
    }
}

#[test]
fn blocks_sharing_a_range_share_one_commitment() {
    // 64 blocks per range: 200 single-blob blocks fall in four ranges.
    let round = round(&Spec::new(200));
    assert_eq!(round.commitments.len(), 4);
    // And leaves of one block share a commitment with the neighbouring blocks of its range.
    let round = avail_cover::synthetic::round(&Spec {
        leaves_per_block: 3,
        blocks_per_range: 2,
        ..Spec::new(12)
    });
    assert_eq!(round.commitments.len(), 2);
}

#[test]
fn commitments_are_sorted_and_unique_in_any_leaf_order() {
    // Ranges are produced in order of leaves, so the commitments in leaf order are not ascending.
    let round = round(&Spec {
        blocks_per_range: 1,
        ..Spec::new(12)
    });
    assert_eq!(round.commitments.len(), 12);
    let (_, cover) = cover_items(Host::new(), &round.items()).unwrap();
    assert!(cover.commitments.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(cover.commitments, round.commitments);
}

#[test]
fn the_guest_does_not_poll_past_the_last_leaf() {
    let round = round(&Spec::new(5));
    let mut polled = 0;
    let leaves = round.leaves.iter().cloned().map(|leaf| {
        polled += 1;
        Ok::<_, LeafError>(leaf)
    });
    cover(Host::new(), &round.header, leaves).unwrap();
    assert_eq!(polled, 5);
}

#[test]
fn the_builder_reports_progress() {
    let round = round(&Spec::new(3));
    let mut builder = CoverBuilder::new(Host::new(), &round.header).unwrap();
    assert_eq!(builder.count(), 0);
    builder.push(&round.leaves[0]).unwrap();
    assert_eq!(builder.count(), 1);
}

/// A tree over inputs as the server builds it, through `MerkleTreeBuilder`: the root of the
/// synthetic round equals what `ComputeInput::process` produces under the leaf rule of
/// `CRISPProgram`.
#[test]
fn the_root_equals_the_one_the_server_rebuilds() {
    let (params, _) = build_pair_for_preset(BfvPreset::InsecureThreshold64).unwrap();
    let params = encode_bfv_params(&params);
    let fixture: serde_json::Value = serde_json::from_slice(
        &std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../packages/crisp-contracts/tests/fixtures/input-tree.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let ballot = hex::decode(
        fixture["inputs"][0]["encryptedVote"]
            .as_str()
            .unwrap()
            .trim_start_matches("0x"),
    )
    .unwrap();
    for n in [1u64, 2, 3, 4, 5, 9, 17, 33] {
        let round = round(&Spec::new(n));
        // The server hashes `keccak256(ciphertext)`, and the output ciphertext must deserialize,
        // so every input carries the real ballot of the contract fixture.
        let ciphertexts: Vec<(Vec<u8>, u64)> = (0..n).map(|i| (ballot.clone(), i)).collect();
        let published: Vec<PublishedData> = round
            .leaves
            .iter()
            .map(|leaf| {
                let mut metadata = leaf.slot.to_vec();
                metadata.extend_from_slice(&leaf.parent_plus_one.to_be_bytes()[3..]);
                PublishedData {
                    commitment: Some(leaf.commitment),
                    metadata,
                }
            })
            .collect();
        let result = ComputeInput {
            fhe_inputs: FHEInputs {
                ciphertexts: ciphertexts.clone(),
                params: params.clone(),
            },
            published,
        }
        .process(
            // Membership of the tree is what this asserts; the processor reads every input and
            // returns a ciphertext that deserializes.
            |inputs| {
                let mut first = None;
                for (bytes, _) in inputs.ciphertexts {
                    first.get_or_insert(bytes);
                }
                first.unwrap_or_default()
            },
            InputPolicy {
                leaf: e3_user_program::policy::leaf,
                select: all_inputs,
            },
        )
        .expect("the round processes");

        // Our tree over the same preimages.
        let leaves: Vec<Leaf> = round
            .leaves
            .iter()
            .zip(&ciphertexts)
            .map(|(leaf, (bytes, _))| Leaf {
                ct_hash: Host::keccak256(bytes),
                ..leaf.clone()
            })
            .collect();
        let mut host = Host::new();
        let mut tree = avail_cover::InputTree::new(n);
        for leaf in &leaves {
            let digest = avail_cover::leaf_digest::<Host>(
                &leaf.ct_hash,
                &leaf.commitment,
                &leaf.slot,
                leaf.parent_plus_one,
            )
            .unwrap();
            let element = host.field_from_be(&digest).unwrap();
            tree.push(&mut host, element);
        }
        let root = tree.finish(&mut host).unwrap();
        let mut expected = [0u8; 32];
        expected[32 - result.merkle_root.len()..].copy_from_slice(&result.merkle_root);
        assert!(
            host.eq(&root, &host.field_from_be(&expected).unwrap()),
            "n = {n}"
        );
    }
}

/// Roots that real `CRISPProgram` contracts produced, for the leaves they were built over
/// (`program/tests/onchain_root_agreement.rs` holds the same against the Secure Process).
fn the_root_equals_the_one_a_contract_produced<B: Backend>(make: impl Fn() -> B) {
    for file in ["input-tree.json", "input-tree-append.json"] {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../packages/crisp-contracts/tests/fixtures")
            .join(file);
        let fixture: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let inputs = fixture["inputs"].as_array().unwrap();
        let mut backend = make();
        let mut tree = avail_cover::InputTree::new(inputs.len() as u64);
        for entry in inputs {
            let bytes = hex::decode(
                entry["encryptedVote"]
                    .as_str()
                    .unwrap()
                    .trim_start_matches("0x"),
            )
            .unwrap();
            let digest = avail_cover::leaf_digest::<B>(
                &B::keccak256(&bytes),
                &unhex(entry["commitment"].as_str().unwrap()),
                &unhex(entry["slot"].as_str().unwrap()),
                entry["parentIndexPlusOne"].as_u64().unwrap(),
            )
            .unwrap();
            let leaf = backend.field_from_be(&digest).unwrap();
            tree.push(&mut backend, leaf);
        }
        let root = tree.finish(&mut backend).unwrap();
        let expected = backend
            .field_from_be(&unhex(fixture["inputRoot"].as_str().unwrap()))
            .unwrap();
        assert!(backend.eq(&root, &expected), "{file}");
    }
}
backends!(contract_roots, the_root_equals_the_one_a_contract_produced);

#[test]
fn ranges_digest_is_the_keccak_of_the_packed_commitments() {
    let commitments = [[1u8; 32], [2; 32]];
    assert_eq!(
        ranges_digest::<Host>(&commitments),
        Host::keccak256(&[[1u8; 32], [2; 32]].concat())
    );
    // The digest of no ranges is the hash of nothing; L1 never accepts it (at least one range).
    assert_eq!(ranges_digest::<Host>(&[]), Host::keccak256(&[]));
}

#[test]
fn headers_and_leaves_survive_encoding() {
    let round = round(&Spec {
        leaves_per_block: 3,
        ..Spec::new(7)
    });
    assert_eq!(
        Header::decode(&round.header.encode()).unwrap(),
        round.header
    );
    for leaf in &round.leaves {
        assert_eq!(&Leaf::decode(&leaf.encode()).unwrap(), leaf);
    }
}
