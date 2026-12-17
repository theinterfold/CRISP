// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! `avail-cover` on the zkVM's instructions, against expectations the host computed
//! (`crates/avail-cover/examples/avail_cover_fixture.rs`). The first input item is the mode byte;
//! a check that fails panics, so a run that does not complete is a failure. Every mode reveals the
//! SHA-256 digest of the bytes it was expected to compute, which the host knows, so a run that
//! checked nothing cannot reveal the right digest. No computed field element is serialized: a
//! result is compared with `Backend::eq` (OpenVM's `iseqmod`, which enforces both operands
//! reduced) and the expected bytes are what is hashed.
//!
//! Modes: 0 Poseidon pairs, 1 digest reduction, 2 input roots, 3 whole-round outcomes,
//! 4 the availability guest itself.

openvm::init!();

use avail_cover::{
    cover, cover_items, journal, leaf_digest, reduce_digest, Accelerated, Backend, Header,
    InputTree, Leaf,
};
use openvm_sha2::{Digest, Sha256};

fn main() {
    let mode = openvm::io::read_vec();
    let revealed = match mode.as_slice() {
        [0] => poseidon_pairs(&openvm::io::read_vec()),
        [1] => digest_reduction(&openvm::io::read_vec()),
        [2] => input_roots(&openvm::io::read_vec()),
        [3] => round_outcomes(&openvm::io::read_vec()),
        [4] => availability(),
        _ => panic!("unknown mode"),
    };
    for (index, word) in revealed.chunks_exact(4).enumerate() {
        openvm::io::reveal_u32(u32::from_le_bytes(word.try_into().unwrap()), index);
    }
}

fn element(backend: &Accelerated, bytes: &[u8]) -> <Accelerated as Backend>::Field {
    backend
        .field_from_be(bytes.try_into().expect("32 bytes"))
        .expect("a canonical element")
}

/// Records of `a || b || Poseidon(a, b)`.
fn poseidon_pairs(records: &[u8]) -> [u8; 32] {
    let mut backend = Accelerated;
    let mut digest = Sha256::new();
    for record in records.chunks_exact(96) {
        let (a, b) = (
            element(&backend, &record[..32]),
            element(&backend, &record[32..64]),
        );
        let expected = element(&backend, &record[64..]);
        let hash = backend.hash2(&a, &b);
        assert!(
            backend.eq(&hash, &expected),
            "Poseidon differs from light-poseidon"
        );
        digest.update(&record[64..]);
    }
    assert_eq!(records.len() % 96, 0);
    digest.finalize().into()
}

/// Records of `digest || digest mod p`.
fn digest_reduction(records: &[u8]) -> [u8; 32] {
    let backend = Accelerated;
    let mut out = Sha256::new();
    for record in records.chunks_exact(64) {
        let reduced = reduce_digest(record[..32].try_into().unwrap());
        assert_eq!(
            reduced[..],
            record[32..],
            "reduction differs from big integers"
        );
        assert!(backend.field_from_be(&reduced).is_some());
        out.update(&record[32..]);
    }
    assert_eq!(records.len() % 64, 0);
    out.finalize().into()
}

/// A count, then per root: `n u64 LE`, `n` records of
/// `ct_hash || commitment || slot || parent_plus_one u64 LE`, the expected root.
fn input_roots(data: &[u8]) -> [u8; 32] {
    let mut backend = Accelerated;
    let (count, mut rest) = data.split_at(8);
    let mut out = Sha256::new();
    for _ in 0..u64::from_le_bytes(count.try_into().unwrap()) {
        let (n, tail) = rest.split_at(8);
        let n = u64::from_le_bytes(n.try_into().unwrap());
        let (records, tail) = tail.split_at(n as usize * 92);
        let (expected, tail) = tail.split_at(32);
        rest = tail;
        let mut tree = InputTree::new(n);
        for record in records.chunks_exact(92) {
            let digest = leaf_digest::<Accelerated>(
                record[..32].try_into().unwrap(),
                record[32..64].try_into().unwrap(),
                record[64..84].try_into().unwrap(),
                u64::from_le_bytes(record[84..].try_into().unwrap()),
            )
            .expect("a leaf digest");
            let leaf = element(&backend, &digest);
            tree.push(&mut backend, leaf);
        }
        let root = tree.finish(&mut backend).expect("a root");
        let expected_element = element(&backend, expected);
        assert!(
            backend.eq(&root, &expected_element),
            "input root of {n} leaves"
        );
        out.update(expected);
    }
    assert!(rest.is_empty());
    out.finalize().into()
}

/// Per case: `item count u32 LE`, then each item as `len u32 LE || bytes`, then the expected outcome
/// `code u32 LE || index u32 LE || sha256(journal) (zero for a refusal)`. A case that needs another
/// outcome than the expected one panics.
fn round_outcomes(data: &[u8]) -> [u8; 32] {
    let mut input = Reader(data);
    let mut out = Sha256::new();
    while !input.0.is_empty() {
        let count = input.u32();
        let items: Vec<&[u8]> = (0..count)
            .map(|_| {
                let len = input.u32() as usize;
                input.take(len)
            })
            .collect();
        let expected = input.take(40);
        let mut outcome = [0u8; 40];
        match cover_items(Accelerated, &items) {
            Ok((header, cover)) => {
                outcome[8..]
                    .copy_from_slice(&Sha256::digest(journal::<Accelerated>(&header, &cover)));
            }
            Err(error) => {
                outcome[..4].copy_from_slice(&error.code().to_le_bytes());
                outcome[4..8].copy_from_slice(&(error.index() as u32).to_le_bytes());
            }
        }
        assert_eq!(
            &outcome[..],
            expected,
            "a round has another outcome than the host's"
        );
        out.update(expected);
    }
    out.finalize().into()
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> &'a [u8] {
        let (head, tail) = self.0.split_at(count);
        self.0 = tail;
        head
    }

    fn u32(&mut self) -> u32 {
        u32::from_le_bytes(self.take(4).try_into().unwrap())
    }
}

/// The availability guest: the header, then one item per leaf. Any failed check panics.
fn availability() -> [u8; 32] {
    let header = Header::decode(&openvm::io::read_vec()).expect("Invalid header");
    let leaves = (0..header.n).map(|_| Leaf::decode(&openvm::io::read_vec()));
    // `cover` takes exactly `n` items from the iterator, so nothing is read past the last leaf.
    let cover = cover(Accelerated, &header, leaves).expect("No availability cover");
    Sha256::digest(journal::<Accelerated>(&header, &cover)).into()
}
