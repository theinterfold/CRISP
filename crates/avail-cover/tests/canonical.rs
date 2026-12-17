// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! The canonical-representation rule. OpenVM's modular arithmetic may leave a result above the
//! modulus, so: (1) the journal's root word is the header's bytes; (2) the header root is below
//! `p` and compared with the modular equality; (3) no field element is serialized; (4) a leaf
//! enters the field by explicit reduction; (5) all constants are canonical (see
//! `poseidon_constants.rs` for (5), `differential.rs` for the reduction boundaries of (4)).

mod common;

use avail_cover::synthetic::{negative_cases, round, Spec};
use avail_cover::{cover_items, journal, Backend, Cover, Error, Header, FIELD_MODULUS_BE};
use common::*;

fn canonical_round() -> avail_cover::synthetic::Round {
    avail_cover::synthetic::negative_subject()
}

/// Rule (1): the journal's root word is the header's 32 bytes, whatever they are, and so is every
/// root a cover was proven for.
fn the_journal_root_is_the_header_root<B: Backend>(make: impl Fn() -> B) {
    for spec in [Spec::new(1), Spec::new(5), Spec::new(64)] {
        let round = round(&spec);
        let (header, cover) = cover_items(make(), &round.items()).unwrap();
        let bytes = journal::<B>(&header, &cover);
        assert_eq!(&bytes[160..192], &round.header.root);
    }
    // A header root that is not canonical is copied as it is by `journal` (L1 supplies the word)
    // but never gets a cover: see the refusals below.
    let header = Header {
        root: [0xff; 32],
        ..canonical_round().header
    };
    let cover = Cover {
        root: header.root,
        commitments: vec![[1; 32]],
    };
    assert_eq!(&journal::<B>(&header, &cover)[160..192], &[0xff; 32]);
}
backends!(journal_root, the_journal_root_is_the_header_root);

/// Rule (2): a root at or above `p` is refused before any leaf is read, including the form of a
/// valid root that a modular comparison would accept.
fn non_canonical_roots_are_refused<B: Backend>(make: impl Fn() -> B) {
    let round = canonical_round();
    let cases: Vec<_> = negative_cases(&round)
        .into_iter()
        .filter(|case| case.error == Error::RootNotCanonical)
        .collect();
    let names: Vec<&str> = cases.iter().map(|case| case.name.as_str()).collect();
    assert_eq!(names, ["root equal to p", "root above p", "root plus p"]);
    for case in cases {
        // Refused with no leaf read: the header alone decides.
        assert_eq!(
            cover_items(make(), &case.items[..1]).err(),
            Some(Error::RootNotCanonical),
            "{}",
            case.name
        );
    }
}
backends!(refused_roots, non_canonical_roots_are_refused);

/// The root plus `p` is congruent to the right root: only the canonical check refuses it.
fn a_congruent_root_is_not_accepted<B: Backend>(make: impl Fn() -> B) {
    let round = canonical_round();
    let backend = make();
    let root = num_bigint::BigUint::from_bytes_be(&round.header.root);
    let p = num_bigint::BigUint::from_bytes_be(&FIELD_MODULUS_BE);
    let congruent = (&root + &p).to_bytes_be();
    let mut bytes = [0u8; 32];
    bytes[32 - congruent.len()..].copy_from_slice(&congruent);
    // The field refuses it, so no comparison, modular or not, ever sees it.
    assert!(backend.field_from_be(&bytes).is_none());
    let header = Header {
        root: bytes,
        ..round.header.clone()
    };
    let mut items = round.items();
    items[0] = header.encode().to_vec();
    assert_eq!(
        cover_items(make(), &items).err(),
        Some(Error::RootNotCanonical)
    );
}
backends!(congruent_root, a_congruent_root_is_not_accepted);

/// The largest canonical root, `p - 1`, is accepted by the header check.
fn the_largest_canonical_root_passes_the_header_check<B: Backend>(make: impl Fn() -> B) {
    let round = canonical_round();
    let mut root = FIELD_MODULUS_BE;
    root[31] -= 1;
    let header = Header {
        root,
        ..round.header.clone()
    };
    let mut items = round.items();
    items[0] = header.encode().to_vec();
    // Refused later, for the leaves' root is another one, not for its representation.
    assert_eq!(cover_items(make(), &items).err(), Some(Error::RootMismatch));
}
backends!(
    largest_root,
    the_largest_canonical_root_passes_the_header_check
);

/// Rule (3): the backend has no way to turn a field element into bytes, so a computed element
/// cannot reach the journal. The journal is a function of the header and the commitments alone.
#[test]
fn the_journal_is_a_function_of_the_header_and_the_commitments() {
    let round = canonical_round();
    let (header, cover) = cover_items(Host::new(), &round.items()).unwrap();
    let again = journal::<Host>(
        &header,
        &Cover {
            root: [0xaa; 32], // the cover's own root field is not what the journal reads
            commitments: cover.commitments.clone(),
        },
    );
    assert_eq!(again, journal::<Host>(&header, &cover));
}
