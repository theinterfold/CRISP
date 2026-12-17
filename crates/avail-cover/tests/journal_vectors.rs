// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! `tests/data/journal-vectors.json` pins the journal that guest B reveals and the cover tail that
//! L1 decodes, for the Solidity tests (`AvailCover.journal`, `AvailCover.decode`) to check against.
//! This test regenerates it and compares; `UPDATE_JOURNAL_VECTORS=1` rewrites the file.

use avail_cover::{
    abi_encode_tail, journal, ranges_digest, Backend, Cover, Header, Host, DOMAIN, JOURNAL_LEN,
};
use serde_json::{json, Value};

const FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/data/journal-vectors.json"
);

fn hex32(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

/// `count` deterministic bytes from `seed`: keccak256 in counter mode.
fn stream(seed: &str, count: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(count + 32);
    let mut block = 0u64;
    while out.len() < count {
        let mut input = seed.as_bytes().to_vec();
        input.extend_from_slice(&block.to_be_bytes());
        out.extend_from_slice(&Host::keccak256(&input));
        block += 1;
    }
    out.truncate(count);
    out
}

fn word(seed: &str) -> [u8; 32] {
    stream(seed, 32).try_into().unwrap()
}

/// `count` commitments in strictly ascending order.
fn ascending(seed: &str, count: usize) -> Vec<[u8; 32]> {
    let mut commitments: Vec<[u8; 32]> = (0..count).map(|i| word(&format!("{seed}/{i}"))).collect();
    commitments.sort_unstable();
    commitments.dedup();
    assert_eq!(commitments.len(), count);
    commitments
}

fn u256_dec(be: &[u8; 32]) -> String {
    num_bigint::BigUint::from_bytes_be(be).to_string()
}

fn pad_u64(value: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..].copy_from_slice(&value.to_be_bytes());
    out
}

fn journal_case(
    name: &str,
    chain_id: u64,
    program: [u8; 20],
    e3_id: [u8; 32],
    n: u64,
    root: [u8; 32],
    commitments: Vec<[u8; 32]>,
) -> Value {
    let header = Header {
        chain_id,
        program,
        e3_id,
        n,
        root,
    };
    let cover = Cover {
        root,
        commitments: commitments.clone(),
    };
    let bytes = journal::<Host>(&header, &cover);
    json!({
        "name": name,
        "chainId": chain_id.to_string(),
        "program": hex32(&program),
        "e3Id": u256_dec(&e3_id),
        "numInputs": n.to_string(),
        "inputRoot": hex32(&root),
        "commitments": commitments.iter().map(|c| hex32(c)).collect::<Vec<_>>(),
        "rangesDigest": hex32(&ranges_digest::<Host>(&commitments)),
        "rangeCount": commitments.len().to_string(),
        "journal": hex32(&bytes),
        "journalSha256": hex32(&Host::sha256(&[&bytes])),
    })
}

fn tail_case(name: &str, seal_len: usize, ranges: usize) -> Value {
    let seal = stream(&format!("{name}/seal"), seal_len);
    let commitments = ascending(&format!("{name}/commitment"), ranges);
    let pairs: Vec<([u8; 32], [u8; 32])> = commitments
        .iter()
        .enumerate()
        .map(|(i, commitment)| (word(&format!("{name}/range-hash/{i}")), *commitment))
        .collect();
    json!({
        "name": name,
        "seal": hex32(&seal),
        "ranges": pairs.iter().map(|(hash, commitment)| json!({
            "rangeHash": hex32(hash),
            "commitment": hex32(commitment),
        })).collect::<Vec<_>>(),
        "tail": hex32(&abi_encode_tail(&seal, &pairs)),
    })
}

fn generate() -> Value {
    let mut program = [0u8; 20];
    program.copy_from_slice(&stream("program", 20));
    let max_word = [0xffu8; 32];
    // `p - 1`, the largest canonical root.
    let mut max_root = avail_cover::FIELD_MODULUS_BE;
    max_root[31] -= 1;

    let journals = vec![
        journal_case(
            "one leaf, one range",
            1,
            program,
            pad_u64(7),
            1,
            word("root/one"),
            ascending("c/one", 1),
        ),
        journal_case(
            "mainnet-sized ids",
            1,
            program,
            word("e3/large"),
            300,
            word("root/300"),
            ascending("c/three", 3),
        ),
        journal_case(
            "Sepolia, 65,536 leaves, 80 ranges",
            11_155_111,
            [0xff; 20],
            max_word,
            65_536,
            max_root,
            ascending("c/eighty", 80),
        ),
        journal_case(
            "largest chain id and two ranges",
            u64::MAX,
            program,
            pad_u64(u64::MAX),
            2,
            word("root/two"),
            ascending("c/two", 2),
        ),
        journal_case(
            "the range cap",
            1,
            program,
            word("e3/cap"),
            65_536,
            word("root/cap"),
            ascending("c/cap", 1024),
        ),
    ];

    let tails = vec![
        tail_case("a proof-sized seal and one range", 1856, 1),
        tail_case("three ranges", 1856, 3),
        tail_case("a seal of one byte", 1, 2),
        tail_case("a seal of 31 bytes", 31, 2),
        tail_case("a seal of 32 bytes", 32, 2),
        tail_case("a seal of 33 bytes", 33, 2),
        tail_case("eighty ranges", 1856, 80),
    ];

    json!({
        "source": "Generated by crates/avail-cover/tests/journal_vectors.rs. A journal is nine 32-byte words: DOMAIN, chainId, program, e3Id, numInputs, inputRoot, rangesDigest, rangeCount, 0; guest B reveals sha256(journal). rangesDigest = keccak256(commitment_1 || ... || commitment_m). A tail is abi.encode(bytes seal, (bytes32 rangeHash, bytes32 commitment)[] ranges); chainId, e3Id, numInputs and rangeCount are decimal strings.",
        "domain": hex32(&DOMAIN),
        "journalLength": JOURNAL_LEN,
        "journals": journals,
        "tails": tails,
    })
}

#[test]
fn checked_in_vectors_are_what_the_crate_produces() {
    let expected = format!("{}\n", serde_json::to_string_pretty(&generate()).unwrap());
    if std::env::var_os("UPDATE_JOURNAL_VECTORS").is_some() {
        std::fs::write(FILE, &expected).unwrap();
    }
    let current = std::fs::read_to_string(FILE).unwrap();
    assert!(
        current == expected,
        "tests/data/journal-vectors.json is stale; rerun with UPDATE_JOURNAL_VECTORS=1"
    );
}

#[test]
fn domain_is_the_keccak_of_its_name() {
    assert_eq!(DOMAIN, Host::keccak256(b"CRISP_AVAIL_COVER_V1"));
}

#[test]
fn journal_words_sit_at_the_offsets_l1_encodes_them() {
    let header = Header {
        chain_id: 0x0102_0304_0506_0708,
        program: [0xaa; 20],
        e3_id: [0xbb; 32],
        n: 0x1112_1314_1516_1718,
        root: [0xcc; 32],
    };
    let cover = Cover {
        root: header.root,
        commitments: vec![[1; 32], [2; 32], [3; 32]],
    };
    let out = journal::<Host>(&header, &cover);
    let word = |i: usize| &out[32 * i..32 * (i + 1)];
    assert_eq!(word(0), DOMAIN);
    assert_eq!(word(1), pad_u64(0x0102_0304_0506_0708));
    let mut program = [0u8; 32];
    program[12..].copy_from_slice(&[0xaa; 20]);
    assert_eq!(word(2), program);
    assert_eq!(word(3), [0xbb; 32]);
    assert_eq!(word(4), pad_u64(0x1112_1314_1516_1718));
    assert_eq!(word(5), [0xcc; 32]);
    let packed: Vec<u8> = [[1u8; 32], [2; 32], [3; 32]].concat();
    assert_eq!(word(6), Host::keccak256(&packed));
    assert_eq!(word(7), pad_u64(3));
    assert_eq!(word(8), [0; 32]);
}
