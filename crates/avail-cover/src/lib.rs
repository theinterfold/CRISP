// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! The availability cover of a CRISP input tree.
//!
//! One implementation of the statement the availability guest ("guest B") proves, shared by the
//! guest and by every host that predicts its journal: each of the `n` leaves of an input tree
//! has its ciphertext hash under an Avail data-root commitment. The crate is `no_std` with
//! `alloc`; [`Backend`] supplies the hashes and the BN254 field, so the host
//! ([`Host`], feature `std`) and the guest ([`Accelerated`], feature `openvm`) run the same
//! logic.
//!
//! Every failed check is an [`Error`]: there is no partial result, so a guest that unwraps it
//! has no valid execution for an input that fails any of them.
//!
//! **Canonical representation.** OpenVM's modular arithmetic does not guarantee a result below the
//! modulus. So the root in the journal is copied from the header bytes and never serialized from a
//! computed field element, the computed root is compared to the header root with the modular
//! equality (which enforces both operands reduced), and a field element only ever enters the
//! backend through [`Backend::field_from_be`], which refuses non-canonical bytes after an explicit
//! reduction of the leaf digest.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

mod avail;
mod backend;
mod cover;
mod encoding;
mod error;
mod journal;
mod leaf;
pub mod poseidon_t3_constants;
mod tree;

#[cfg(feature = "openvm")]
mod accelerated;
#[cfg(feature = "std")]
mod host;
#[cfg(feature = "test-support")]
pub mod synthetic;
#[cfg(feature = "std")]
mod tail;

#[cfg(feature = "openvm")]
pub use accelerated::Accelerated;
pub use avail::{verify_avail_proof, MAX_PROOF_LEN};
pub use backend::Backend;
pub use cover::{cover, cover_items, Cover, CoverBuilder};
pub use encoding::{AvailProof, Header, Leaf, HEADER_LEN};
pub use error::{Error, LeafError};
#[cfg(feature = "std")]
pub use host::Host;
pub use journal::{journal, ranges_digest, DOMAIN, JOURNAL_LEN};
pub use leaf::{leaf_digest, reduce_digest, FIELD_MODULUS_BE};
#[cfg(feature = "std")]
pub use tail::abi_encode_tail;
pub use tree::{depth_for, InputTree};
