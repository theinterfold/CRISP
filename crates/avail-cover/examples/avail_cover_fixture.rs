// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! Writes the inputs of `guest-check` and what it must reveal for each, computed on the host:
//!
//! ```text
//! cargo run --release -p avail-cover --example avail_cover_fixture -- <output-directory>
//! ```
//!
//! Every subdirectory holds `input.json` (the items for `cargo openvm run --input`) and
//! `expected.txt` (the bytes the guest reveals, as the run prints them). `refused/*` inputs hold
//! no `expected.txt`: the availability guest must not complete on them. `cover-1024` also holds
//! `journal.bin`, the nine-word journal the host predicts, for the instruction budget run.
//! `guest-avail/` holds the same for the availability guest itself (`guest-avail/`, whose input has
//! no mode item): rounds it must complete, each with `journal.bin`, and `refused/`.

#[path = "../tests/common/mod.rs"]
mod common;

use avail_cover::synthetic::{
    digest_cases, fixture_preimage, negative_cases, negative_subject, other_commitment_cases,
    pair_cases, round, Round, Spec,
};
use avail_cover::{cover_items, journal, Backend, Host, JOURNAL_LEN};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

fn main() {
    let output = PathBuf::from(
        std::env::args()
            .nth(1)
            .expect("usage: avail_cover_fixture <output-directory>"),
    );
    std::fs::create_dir_all(&output).unwrap();
    pairs(&output);
    digests(&output);
    roots(&output);
    outcomes(&output);
    covers(&output);
    refused(&output);
    guest_avail(&output);
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Host::sha256(&[bytes])
}

/// Items as `cargo openvm run` reads them: hex prefixed with 0x01, which marks bytes.
fn write_input(dir: &Path, items: &[Vec<u8>]) {
    std::fs::create_dir_all(dir).unwrap();
    let input: Vec<String> = items
        .iter()
        .map(|item| format!("0x01{}", hex::encode(item)))
        .collect();
    std::fs::write(
        dir.join("input.json"),
        json!({ "input": input }).to_string(),
    )
    .unwrap();
}

fn write_expected(dir: &Path, revealed: [u8; 32]) {
    let list: Vec<String> = revealed.iter().map(u8::to_string).collect();
    std::fs::write(dir.join("expected.txt"), format!("[{}]\n", list.join(", "))).unwrap();
}

fn mode(byte: u8) -> Vec<u8> {
    vec![byte]
}

fn pairs(output: &Path) {
    let cases = pair_cases(10_000);
    let mut records = Vec::with_capacity(cases.len() * 96);
    let mut expected = Vec::new();
    for (a, b, hash) in &cases {
        records.extend_from_slice(a);
        records.extend_from_slice(b);
        records.extend_from_slice(hash);
        expected.extend_from_slice(hash);
    }
    let dir = output.join("pairs");
    write_input(&dir, &[mode(0), records]);
    write_expected(&dir, sha256(&expected));
}

fn digests(output: &Path) {
    let mut records = Vec::new();
    let mut expected = Vec::new();
    for (digest, reduced) in digest_cases() {
        records.extend_from_slice(&digest);
        records.extend_from_slice(&reduced);
        expected.extend_from_slice(&reduced);
    }
    let dir = output.join("digests");
    write_input(&dir, &[mode(1), records]);
    write_expected(&dir, sha256(&expected));
}

type Preimage = ([u8; 32], [u8; 32], [u8; 20], u64);

/// A tree to build: its leaf preimages and the root it must have.
struct RootCase {
    preimages: Vec<Preimage>,
    root: [u8; 32],
}

/// The roots of the fixtures of `tests/data/poseidon-vectors.json`, which the Aztec L1 contract
/// tests and an independent circom Poseidon agree on, and roots at `2^k - 1, 2^k, 2^k + 1` from a
/// naively built padded tree.
fn roots(output: &Path) {
    let fixtures: Value =
        serde_json::from_slice(&std::fs::read(common::data("poseidon-vectors.json")).unwrap())
            .unwrap();
    let mut small = Vec::new();
    let mut large = Vec::new();
    for case in fixtures["cases"].as_array().unwrap() {
        let n = case["n"].as_u64().unwrap();
        let tree = RootCase {
            preimages: (0..n).map(fixture_preimage).collect(),
            root: common::unhex(case["root"].as_str().unwrap()),
        };
        if n == 65_536 {
            large.push(tree);
        } else {
            small.push(tree);
        }
    }
    let mut counts = vec![1u64, 2, 3, 4, 5, 6, 7];
    for k in 3..=9u32 {
        counts.extend([(1u64 << k) - 1, 1 << k, (1 << k) + 1]);
    }
    let edge: Vec<RootCase> = counts
        .into_iter()
        .map(|n| {
            let round = round(&Spec::new(n));
            RootCase {
                preimages: round
                    .leaves
                    .iter()
                    .map(|leaf| {
                        (
                            leaf.ct_hash,
                            leaf.commitment,
                            leaf.slot,
                            leaf.parent_plus_one,
                        )
                    })
                    .collect(),
                root: round.header.root,
            }
        })
        .collect();
    for (name, set) in [
        ("roots-fixtures", small),
        ("roots-edge", edge),
        ("roots-65536", large),
    ] {
        let dir = output.join(name);
        write_input(&dir, &[mode(2), root_records(&set)]);
        let roots: Vec<u8> = set.iter().flat_map(|tree| tree.root).collect();
        write_expected(&dir, sha256(&roots));
    }
}

fn root_records(set: &[RootCase]) -> Vec<u8> {
    let mut out = (set.len() as u64).to_le_bytes().to_vec();
    for tree in set {
        out.extend_from_slice(&(tree.preimages.len() as u64).to_le_bytes());
        for (ct_hash, commitment, slot, parent) in &tree.preimages {
            out.extend_from_slice(ct_hash);
            out.extend_from_slice(commitment);
            out.extend_from_slice(slot);
            out.extend_from_slice(&parent.to_le_bytes());
        }
        out.extend_from_slice(&tree.root);
    }
    out
}

/// The outcome the host expects of a round: `code u32 || index u32 || sha256(journal)`.
fn outcome(items: &[Vec<u8>]) -> [u8; 40] {
    let mut out = [0u8; 40];
    match cover_items(Host::new(), items) {
        Ok((header, cover)) => {
            out[8..].copy_from_slice(&sha256(&journal::<Host>(&header, &cover)));
        }
        Err(error) => {
            out[..4].copy_from_slice(&error.code().to_le_bytes());
            out[4..8].copy_from_slice(&(error.index() as u32).to_le_bytes());
        }
    }
    out
}

fn case_record(items: &[Vec<u8>], expected: [u8; 40]) -> Vec<u8> {
    let mut out = (items.len() as u32).to_le_bytes().to_vec();
    for item in items {
        out.extend_from_slice(&(item.len() as u32).to_le_bytes());
        out.extend_from_slice(item);
    }
    out.extend_from_slice(&expected);
    out
}

fn real_selection() -> Vec<usize> {
    (0..common::real_proofs().len()).collect()
}

/// Whole rounds the guest must accept (valid rounds of several shapes and the real bridge
/// proofs) and refuse (every corruption), each with the host's outcome.
fn outcomes(output: &Path) {
    let mut cases: Vec<Vec<Vec<u8>>> = Vec::new();
    for n in [1u64, 2, 3, 5, 8, 9, 17, 20, 129] {
        for (leaves_per_block, blocks_per_range) in [(1, 64), (3, 2), (5, 1000)] {
            cases.push(
                round(&Spec {
                    leaves_per_block,
                    blocks_per_range,
                    seed: n,
                    ..Spec::new(n)
                })
                .items(),
            );
        }
    }
    cases.push(common::round_over(&[0, 1]).1);
    cases.push(common::round_over(&real_selection()).1);
    let subject = negative_subject();
    cases.extend(negative_cases(&subject).into_iter().map(|case| case.items));
    cases.extend(
        other_commitment_cases(&subject)
            .into_iter()
            .map(|(_, items)| items),
    );

    let mut records = Vec::new();
    let mut expected = Vec::new();
    for items in &cases {
        let outcome = outcome(items);
        records.extend(case_record(items, outcome));
        expected.extend_from_slice(&outcome);
    }
    let dir = output.join("outcomes");
    write_input(&dir, &[mode(3), records]);
    write_expected(&dir, sha256(&expected));
}

/// The availability guest on rounds it must complete: n = 1,024 for the instruction budget, and the
/// real bridge proofs.
fn covers(output: &Path) {
    let rounds: Vec<(&str, Vec<Vec<u8>>)> = vec![
        ("cover-1024", round(&Spec::new(1024)).items()),
        ("cover-real", common::round_over(&real_selection()).1),
    ];
    for (name, items) in rounds {
        let (header, cover) = cover_items(Host::new(), &items).unwrap();
        let bytes = journal::<Host>(&header, &cover);
        assert_eq!(bytes.len(), JOURNAL_LEN);
        let dir = output.join(name);
        let mut guest_items = vec![mode(4)];
        guest_items.extend(items);
        write_input(&dir, &guest_items);
        write_expected(&dir, sha256(&bytes));
        std::fs::write(dir.join("journal.bin"), bytes).unwrap();
    }
}

/// Inputs the availability guest must not complete on, one per corruption it can see.
fn refused(output: &Path) {
    let subject: Round = negative_subject();
    for (index, case) in negative_cases(&subject).into_iter().enumerate() {
        if !case.guest {
            continue;
        }
        let dir = output.join("refused").join(format!("{index:02}"));
        let mut guest_items = vec![mode(4)];
        guest_items.extend(case.items);
        write_input(&dir, &guest_items);
        std::fs::write(dir.join("name.txt"), format!("{}\n", case.name)).unwrap();
        // What the guest prints when it stops: its own panic message, or, when the input holds no
        // further item for it to read, the VM's error.
        let message = match case.error {
            avail_cover::Error::HeaderLength => "Invalid header: HeaderLength".to_string(),
            avail_cover::Error::MissingLeaf { .. } => "EndOfInputStream".to_string(),
            error => format!("No availability cover: {error:?}"),
        };
        std::fs::write(dir.join("error.txt"), message).unwrap();
    }
}

/// The inputs of `guest-avail/`: the items of a round without the mode item, the digest of the
/// journal the host predicts, and that journal, for the rounds it must complete; the corruptions
/// it must stop on, as under `refused/`.
fn guest_avail(output: &Path) {
    let root = output.join("guest-avail");
    // Three real Turing proofs of one block (two blobs share its commitment, `leafProof` has
    // length 2), the ten real proofs, and synthetic rounds of several ranges.
    let mut rounds: Vec<(String, Vec<Vec<u8>>)> = vec![
        ("real-3".into(), common::round_over(&[2, 3, 4]).1),
        ("real-all".into(), common::round_over(&real_selection()).1),
    ];
    for n in [1u64, 2, 20, 129] {
        rounds.push((
            format!("synthetic-{n}"),
            round(&Spec {
                leaves_per_block: 3,
                blocks_per_range: 2,
                seed: n,
                ..Spec::new(n)
            })
            .items(),
        ));
    }
    rounds.push(("synthetic-1024".into(), round(&Spec::new(1024)).items()));
    for (name, items) in rounds {
        let (header, cover) = cover_items(Host::new(), &items).unwrap();
        let bytes = journal::<Host>(&header, &cover);
        let dir = root.join(&name);
        write_input(&dir, &items);
        write_expected(&dir, sha256(&bytes));
        std::fs::write(dir.join("journal.bin"), bytes).unwrap();
    }
    let subject: Round = negative_subject();
    for (index, case) in negative_cases(&subject).into_iter().enumerate() {
        if !case.guest {
            continue;
        }
        let dir = root.join("refused").join(format!("{index:02}"));
        write_input(&dir, &case.items);
        std::fs::write(dir.join("name.txt"), format!("{}\n", case.name)).unwrap();
        let message = match case.error {
            avail_cover::Error::HeaderLength => "Invalid header: HeaderLength".to_string(),
            avail_cover::Error::MissingLeaf { .. } => "EndOfInputStream".to_string(),
            error => format!("No availability cover: {error:?}"),
        };
        std::fs::write(dir.join("error.txt"), message).unwrap();
    }
}
