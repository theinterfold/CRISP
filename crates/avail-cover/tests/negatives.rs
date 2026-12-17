// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! One refusal test per failing check of the cover: each corrupts one thing in a valid round and
//! asserts the exact error. The same cases run in the guest (`guest-check`), which must reach the
//! same error through OpenVM's hashes and field.

mod common;

use avail_cover::synthetic::{negative_cases, negative_subject, other_commitment_cases, Round};
use avail_cover::{
    cover, cover_items, Backend, CoverBuilder, Error, Header, LeafError, FIELD_MODULUS_BE,
};
use common::*;

fn subject() -> Round {
    negative_subject()
}

fn every_corruption_is_refused_with_its_error<B: Backend>(make: impl Fn() -> B) {
    let round = subject();
    // The uncorrupted round passes, so each failure below is the corruption's.
    cover_items(make(), &round.items()).expect("the subject round is valid");

    let cases = negative_cases(&round);
    assert!(cases.len() >= 25, "{} cases", cases.len());
    for case in cases {
        let outcome = cover_items(make(), &case.items);
        assert_eq!(
            outcome.as_ref().err(),
            Some(&case.error),
            "{}: {outcome:?}",
            case.name
        );
    }
}
backends!(negatives, every_corruption_is_refused_with_its_error);

/// Every refusal path of `Error` and `LeafError` is exercised by at least one case.
#[test]
fn the_cases_cover_every_refusal() {
    let codes: std::collections::BTreeSet<u32> = negative_cases(&subject())
        .iter()
        .map(|case| case.error.code())
        .collect();
    let all = [
        Error::HeaderLength,
        Error::NoLeaves,
        Error::RootNotCanonical,
        Error::MissingLeaf { index: 0 },
        Error::RootMismatch,
        Error::TrailingItems,
    ];
    for error in all {
        assert!(codes.contains(&error.code()), "{error:?}");
    }
    let leaf_errors = [
        LeafError::ItemLength,
        LeafError::ProofTooLong,
        LeafError::ZeroCtHash,
        LeafError::ParentTooWide,
        LeafError::ZeroBlobRoot,
        LeafError::BlobPath,
        LeafError::BlobIndexNotConsumed,
        LeafError::DataRootIndexNotConsumed,
    ];
    for error in leaf_errors {
        assert!(
            codes.contains(&Error::Leaf { index: 0, error }.code()),
            "{error:?}"
        );
    }
}

/// A different data-root path or bridge root is a well-formed proof of another commitment. The
/// guest cannot tell; L1 refuses it because VectorX holds no such commitment.
fn other_paths_give_other_commitments<B: Backend>(make: impl Fn() -> B) {
    let round = subject();
    for (name, items) in other_commitment_cases(&round) {
        let (_, cover) =
            cover_items(make(), &items).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_ne!(cover.commitments, round.commitments, "{name}");
    }
}
backends!(other_commitments, other_paths_give_other_commitments);

fn the_largest_parent_is_accepted<B: Backend>(make: impl Fn() -> B) {
    // 2^40 - 1 is the largest value `abi.encodePacked(uint40)` carries; 2^40 is refused above. A
    // changed parent changes the leaf, so the root must be the root of the changed round.
    let mut round = subject();
    round.leaves[0].parent_plus_one = (1 << 40) - 1;
    let digests: Vec<[u8; 32]> = round
        .leaves
        .iter()
        .map(|leaf| {
            avail_cover::leaf_digest::<B>(
                &leaf.ct_hash,
                &leaf.commitment,
                &leaf.slot,
                leaf.parent_plus_one,
            )
            .unwrap()
        })
        .collect();
    round.header.root = avail_cover::synthetic::naive_root(&digests);
    cover_items(make(), &round.items()).unwrap();
}
backends!(parent_bound, the_largest_parent_is_accepted);

/// A backend whose field refuses every value: what `FieldNotCanonical` guards against, a reduction
/// that did not produce a canonical element.
struct RefusingField(Host);

impl Backend for RefusingField {
    type Field = <Host as Backend>::Field;
    fn sha256(parts: &[&[u8]]) -> [u8; 32] {
        Host::sha256(parts)
    }
    fn keccak256(data: &[u8]) -> [u8; 32] {
        Host::keccak256(data)
    }
    fn zero(&self) -> Self::Field {
        self.0.zero()
    }
    fn field_from_be(&self, bytes: &[u8; 32]) -> Option<Self::Field> {
        // Accept the header's root (the only value checked before the leaves), refuse leaves.
        (bytes == &subject().header.root).then(|| self.0.field_from_be(bytes))?
    }
    fn hash2(&mut self, left: &Self::Field, right: &Self::Field) -> Self::Field {
        self.0.hash2(left, right)
    }
    fn eq(&self, a: &Self::Field, b: &Self::Field) -> bool {
        self.0.eq(a, b)
    }
}

#[test]
fn a_leaf_that_does_not_reduce_to_a_canonical_element_is_refused() {
    let round = subject();
    let outcome = cover(
        RefusingField(Host::new()),
        &round.header,
        round.items()[1..]
            .iter()
            .map(|item| avail_cover::Leaf::decode(item)),
    );
    assert_eq!(
        outcome.err(),
        Some(Error::Leaf {
            index: 0,
            error: LeafError::FieldNotCanonical
        })
    );
}

#[test]
fn a_header_of_a_round_without_inputs_builds_no_cover() {
    let header = Header {
        n: 0,
        ..subject().header
    };
    assert_eq!(
        CoverBuilder::new(Host::new(), &header).err(),
        Some(Error::NoLeaves)
    );
}

#[test]
fn the_modulus_constant_is_bn254s() {
    assert_eq!(
        num_bigint::BigUint::from_bytes_be(&FIELD_MODULUS_BE).to_string(),
        "21888242871839275222246405745257275088548364400416034343698204186575808495617"
    );
}

#[test]
#[should_panic(expected = "more leaves than the header's n")]
fn pushing_more_leaves_than_n_is_a_bug_of_the_caller() {
    let round = subject();
    let mut builder = CoverBuilder::new(Host::new(), &round.header).unwrap();
    for leaf in round.leaves.iter().chain(&round.leaves[..1]) {
        builder.push(leaf).unwrap();
    }
}
