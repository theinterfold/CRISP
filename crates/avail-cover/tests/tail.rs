// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! The cover tail is `abi.encode(bytes seal, Range[] ranges)`: checked against an independent ABI
//! encoder for every seal length modulo 32, and in the layout `AvailCover.tail` requires (the
//! compute proof's tuple first, with its canonical head, then this tail).

use alloy_sol_types::{sol, SolValue};
use avail_cover::abi_encode_tail;

sol! {
    struct Range {
        bytes32 rangeHash;
        bytes32 commitment;
    }
}

fn ranges(count: usize) -> Vec<([u8; 32], [u8; 32])> {
    (0..count)
        .map(|i| ([i as u8 + 1; 32], [0x80 + i as u8; 32]))
        .collect()
}

#[test]
fn the_tail_is_what_an_abi_encoder_produces() {
    for seal_length in (0..=70).chain([1856, 1857]) {
        let seal: Vec<u8> = (0..seal_length).map(|i| (i * 7) as u8).collect();
        for count in [0, 1, 3, 80] {
            let pairs = ranges(count);
            let expected = (
                alloy_sol_types::private::Bytes::from(seal.clone()),
                pairs
                    .iter()
                    .map(|(range_hash, commitment)| Range {
                        rangeHash: (*range_hash).into(),
                        commitment: (*commitment).into(),
                    })
                    .collect::<Vec<_>>(),
            )
                .abi_encode_params();
            assert_eq!(
                abi_encode_tail(&seal, &pairs),
                expected,
                "seal {seal_length} bytes, {count} ranges"
            );
        }
    }
}

#[test]
fn a_compute_proof_with_the_tail_keeps_the_first_tuple_canonical() {
    // `AvailCover.tail` reads the first tuple's offset (0x60) and seal length to find the tail.
    let seal_a = vec![9u8; 1856];
    let first = (
        alloy_sol_types::private::Bytes::from(seal_a.clone()),
        alloy_sol_types::private::FixedBytes::<32>::from([1u8; 32]),
        alloy_sol_types::private::FixedBytes::<32>::from([2u8; 32]),
    )
        .abi_encode_params();
    let tail = abi_encode_tail(&[5u8; 1856], &ranges(2));
    let proof = [first.as_slice(), &tail].concat();
    assert_eq!(&proof[28..32], &[0, 0, 0, 0x60]);
    let start = 0x80 + seal_a.len().div_ceil(32) * 32;
    assert_eq!(&proof[start..], &tail[..]);
}
