// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! The wire format of the service. All routes except `/health` need `Authorization: Bearer <token>`.
//!
//! * `GET /health`: `200`, no authentication.
//! * `GET /cover/identity`: [`Identity`], the execution commitments the worker is configured for.
//! * `GET /cover/jobs/{id}`: [`JobStatus`], or `404` for a job the service does not hold.
//! * `PUT /cover/jobs/{id}`: the body is the 288-byte journal followed by the guest's input
//!   (`application/octet-stream`); `id` must be the hex SHA-256 of the journal. Idempotent: a job
//!   that exists is left as it is (a failed one is queued again), and the answer is its status.
//! * `DELETE /cover/jobs/{id}`: forget a job.

use crate::JOURNAL_LEN;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The name of a job: the hex SHA-256 of its journal. The journal binds chain, program, round,
/// input root, count and ranges, so equal journals are the same statement.
pub fn job_id(journal: &[u8; JOURNAL_LEN]) -> String {
    hex::encode(Sha256::digest(journal))
}

/// The request body of a job.
pub fn job_body(journal: &[u8; JOURNAL_LEN], input: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(JOURNAL_LEN + input.len());
    body.extend_from_slice(journal);
    body.extend_from_slice(input);
    body
}

/// The execution commitments of the guest the worker proves, `0x` hex.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub app_exe_commit: String,
    pub app_vm_commit: String,
}

/// Where a job stands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum JobStatus {
    Queued,
    Proving,
    Done {
        /// `0x` hex of the seal.
        seal: String,
        /// The execution commitment the proof was made for.
        app_exe_commit: String,
    },
    Failed {
        error: String,
    },
}

/// Whether two `0x` hex commitments are the same value.
pub fn same_commit(left: &str, right: &str) -> bool {
    let strip = |value: &str| value.trim().trim_start_matches("0x").to_lowercase();
    strip(left) == strip(right)
}
