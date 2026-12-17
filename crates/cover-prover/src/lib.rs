// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! Proves the availability cover (guest B) of a CRISP round.
//!
//! The proof needs the machine that proves the compute guest (about 37 GB), not the one that runs
//! the CRISP server. So the server hands the guest's input to a small HTTP service on the prover
//! machine, `cover-prover`, which drives the same `interfold-openvm-prover` worker as the compute
//! guest, and fetches the seal by polling:
//!
//! * [`Prover`] is what the server's pipeline needs: input and journal in, seal out.
//! * [`worker::WorkerProver`] is the worker as a subprocess: used by the service, and by the server
//!   itself for development.
//! * [`service`] is the service: a durable job store keyed by the journal's digest, so a retry of
//!   the same statement, by a restarted server or a restarted service, never proves twice.
//! * [`client::RemoteProver`] is the server's side of it.

use async_trait::async_trait;

pub mod client;
pub mod protocol;
pub mod service;
pub mod worker;

/// Bytes of the availability journal: nine 32-byte words.
pub const JOURNAL_LEN: usize = 9 * 32;

/// Something that proves guest B.
#[async_trait]
pub trait Prover: Send + Sync {
    /// Prove `input` (the guest's items as the worker reads them) and return the seal. The proof
    /// has been checked against `journal` by the worker before it is returned.
    async fn prove(&self, input: Vec<u8>, journal: [u8; JOURNAL_LEN]) -> anyhow::Result<Vec<u8>>;

    /// The caller holds the seal of `journal` (or no longer needs it): whatever the prover keeps
    /// for it may go. Called only after the seal is stored, so that a crash in between finds it
    /// again. Best effort.
    async fn release(&self, _journal: &[u8; JOURNAL_LEN]) {}
}
