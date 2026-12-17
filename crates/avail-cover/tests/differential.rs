// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! The accelerated backend against `light-poseidon` and plain big-integer arithmetic. Natively the
//! accelerated backend runs OpenVM's modular arithmetic on big integers, so this checks its
//! algorithm and constants; the same cases run in the guest (`guest-check`) against the host's
//! expectations to check the instructions.

mod common;

use avail_cover::synthetic::{digest_cases, edge_values, naive_root, pair_cases, round, Spec};
use avail_cover::{reduce_digest, Backend, InputTree, FIELD_MODULUS_BE};
use common::*;
use num_bigint::BigUint;

/// Every pair of `pair_cases` (10,000 random ones among them) hashes as `light-poseidon` hashes it.
#[cfg(feature = "openvm")]
#[test]
fn accelerated_poseidon_equals_light_poseidon() {
    let cases = pair_cases(10_000);
    assert!(cases.len() > 10_000);
    let mut backend = Accelerated;
    for (index, (a, b, expected)) in cases.iter().enumerate() {
        let a = backend.field_from_be(a).unwrap();
        let b = backend.field_from_be(b).unwrap();
        let expected = backend.field_from_be(expected).unwrap();
        let hash = backend.hash2(&a, &b);
        assert!(backend.eq(&hash, &expected), "pair {index}");
    }
}

#[test]
fn asymmetric_pairs_hash_differently() {
    // A transposed MDS matrix or an S-box on the wrong word would still be a function of the pair;
    // it must not be symmetric in it, as circom's is not.
    let cases = pair_cases(0);
    let mut seen = 0;
    for (a, b, hash) in &cases {
        if a == b {
            continue;
        }
        let swapped = cases
            .iter()
            .find(|(c, d, _)| c == b && d == a)
            .map(|(_, _, hash)| hash);
        if let Some(swapped) = swapped {
            assert_ne!(hash, swapped);
            seen += 1;
        }
    }
    assert!(seen >= 30, "only {seen} asymmetric pairs");
}

#[test]
fn the_edge_values_are_canonical_and_cover_the_boundaries() {
    let p = BigUint::from_bytes_be(&FIELD_MODULUS_BE);
    let values: Vec<BigUint> = edge_values()
        .iter()
        .map(|value| BigUint::from_bytes_be(value))
        .collect();
    assert!(values.iter().all(|value| *value < p));
    assert_eq!(values[0], BigUint::from(0u8));
    assert_eq!(values[1], BigUint::from(1u8));
    assert_eq!(values[2], BigUint::from(2u8));
    assert_eq!(values[3], &p - 2u8);
    assert_eq!(values[4], &p - 1u8);
    assert_eq!(&values[5] * 2u8, &p + 1u8);
    // 32-bit limbs of 0xFFFFFFFF and 0, all combinations of the low seven.
    assert_eq!(values.len(), 6 + 128);
    assert!(values.contains(&BigUint::from(0xffff_ffffu32)));
    assert!(values.contains(&((BigUint::from(1u8) << 224u32) - 1u8)));
}

/// The leaf digest's reduction, from the five subtraction boundaries to arbitrary digests.
fn reduction_equals_modular_reduction<B: Backend>(make: impl Fn() -> B) {
    let p = BigUint::from_bytes_be(&FIELD_MODULUS_BE);
    let backend = make();
    let cases = digest_cases();
    // The boundaries are all present: k*p - 1, k*p, k*p + 1 for k = 1..=5.
    for k in 1..=5u32 {
        for delta in [-1i32, 0, 1] {
            let value = &p * k;
            let value = match delta {
                -1 => value - 1u8,
                0 => value,
                _ => value + 1u8,
            };
            assert!(
                cases
                    .iter()
                    .any(|(digest, _)| BigUint::from_bytes_be(digest) == value),
                "{k}p{delta:+}"
            );
        }
    }
    for (digest, expected) in cases {
        let reduced = reduce_digest(&digest);
        let value = BigUint::from_bytes_be(&digest) % &p;
        assert_eq!(BigUint::from_bytes_be(&reduced), value);
        assert_eq!(reduced, expected);
        // The field accepts it, which it does only for a canonical value.
        assert!(backend.field_from_be(&reduced).is_some());
    }
    // The largest digest, 2^256 - 1, reduces by five subtractions.
    assert_eq!(
        BigUint::from_bytes_be(&reduce_digest(&[0xff; 32])),
        ((BigUint::from(1u8) << 256u32) - 1u8) % &p
    );
}
backends!(reduction, reduction_equals_modular_reduction);

fn field_refuses_values_at_or_above_the_modulus<B: Backend>(make: impl Fn() -> B) {
    let backend = make();
    let p = BigUint::from_bytes_be(&FIELD_MODULUS_BE);
    for value in [
        p.clone(),
        &p + 1u8,
        &p * 2u8,
        (BigUint::from(1u8) << 256u32) - 1u8,
    ] {
        let mut bytes = [0u8; 32];
        let raw = value.to_bytes_be();
        bytes[32 - raw.len()..].copy_from_slice(&raw);
        assert!(backend.field_from_be(&bytes).is_none(), "{value}");
    }
    let mut below = FIELD_MODULUS_BE;
    below[31] -= 1;
    assert!(backend.field_from_be(&below).is_some());
}
backends!(field_bounds, field_refuses_values_at_or_above_the_modulus);

/// Roots for `n = 1, 2, 3, 2^k, 2^k + 1` and their neighbours, against a full padded tree built the
/// naive way.
fn roots_equal_the_naive_tree<B: Backend>(make: impl Fn() -> B) {
    let mut counts: Vec<u64> = vec![1, 2, 3, 4, 5, 6, 7];
    for k in 3..=10u32 {
        counts.extend([(1u64 << k) - 1, 1 << k, (1 << k) + 1]);
    }
    for n in counts {
        let spec = Spec {
            leaves_per_block: 4,
            blocks_per_range: 3,
            ..Spec::new(n)
        };
        let round = round(&spec);
        let mut backend = make();
        let mut tree = InputTree::new(n);
        for leaf in &round.leaves {
            let digest = avail_cover::leaf_digest::<B>(
                &leaf.ct_hash,
                &leaf.commitment,
                &leaf.slot,
                leaf.parent_plus_one,
            )
            .unwrap();
            let element = backend.field_from_be(&digest).unwrap();
            tree.push(&mut backend, element);
        }
        let root = tree.finish(&mut backend).unwrap();
        let expected = backend.field_from_be(&round.header.root).unwrap();
        assert!(backend.eq(&root, &expected), "n = {n}");
    }
}
backends!(roots, roots_equal_the_naive_tree);

#[test]
fn the_naive_tree_pads_with_zero_leaves() {
    // Two leaves are a full tree of depth one; three pad to four.
    let leaf = |i: u8| {
        let mut word = [0u8; 32];
        word[31] = i;
        word
    };
    let mut host = Host::new();
    let element = |host: &Host, i: u8| host.field_from_be(&leaf(i)).unwrap();
    let (a, b, c) = (element(&host, 1), element(&host, 2), element(&host, 3));
    let zero = host.zero();
    let (ab, c0) = (host.hash2(&a, &b), host.hash2(&c, &zero));
    let expected = host.hash2(&ab, &c0);
    let root = naive_root(&[leaf(1), leaf(2), leaf(3)]);
    assert!(host.eq(&host.field_from_be(&root).unwrap(), &expected));
}
