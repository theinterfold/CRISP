// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! The OpenVM guest that proves a round's ciphertexts are available on Avail.
//!
//! It reads a header (chain, program, e3 id, `n`, input root), then one item per leaf, in index
//! order, holding one leaf at a time. Any failed check panics, so no input that fails one has a
//! valid execution. It reveals the SHA-256 digest of the nine-word journal that
//! `AvailCover.journal` rebuilds on chain. The items and the journal are defined by `avail-cover`.

openvm::init!();

use avail_cover::{cover, journal, Accelerated, Header, Leaf};
use openvm_sha2::{Digest, Sha256};

fn main() {
    let header = Header::decode(&openvm::io::read_vec()).expect("Invalid header");
    // `cover` takes exactly `n` items from the iterator, so nothing is read past the last leaf.
    let leaves = (0..header.n).map(|_| Leaf::decode(&openvm::io::read_vec()));
    let cover = cover(Accelerated, &header, leaves).expect("No availability cover");
    let digest = Sha256::digest(journal::<Accelerated>(&header, &cover));
    for (index, word) in digest.chunks_exact(4).enumerate() {
        openvm::io::reveal_u32(u32::from_le_bytes(word.try_into().unwrap()), index);
    }
}
