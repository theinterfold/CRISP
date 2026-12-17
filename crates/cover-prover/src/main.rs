// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! `cover-prover`: the service that proves the availability cover on the prover machine. It runs
//! beside `program-runner openvm` and drives the same `interfold-openvm-prover` worker, configured
//! like the compute guest's (`OPENVM_PROVER_BIN`, `OPENVM_PROVER_BIN_CUDA`, `OPENVM_PROVER_CONFIG`),
//! but with the configuration that `write-config` made for the availability guest.
//!
//! | Variable | |
//! |---|---|
//! | `COVER_PROVER_TOKEN` | Required, at least 32 characters: the bearer token the CRISP server presents. |
//! | `COVER_PROVER_BIND_ADDR` | Default `127.0.0.1:13152`. Put TLS in front of any other address. |
//! | `COVER_JOBS_DIR` | Default `./cover-jobs`: the durable jobs and the worker's scratch space. |
//! | `COVER_EXE_COMMIT` | Optional: refuse to start when the worker configuration is for another guest. |
//! | `COVER_PROVE_TIMEOUT_SECS` | Default 21600. |
//! | `COVER_MAX_REQUEST_BYTES` | Default 134217728 (128 MiB; a round of 65,536 leaves is about 40 MB). |

use anyhow::Context;
use crisp_cover_prover::{
    protocol::same_commit,
    service::{self, JobStore, Shared},
    worker::{clean_stale_work, configured_identity, WorkerProver},
};
use std::{path::PathBuf, sync::Arc, time::Duration};
use tracing::info;

fn env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

fn absolute_file(name: &str) -> anyhow::Result<Option<PathBuf>> {
    let Some(value) = env(name) else {
        return Ok(None);
    };
    let path = PathBuf::from(value);
    anyhow::ensure!(
        path.is_absolute() && path.is_file(),
        "{name} must name an existing file by its absolute path"
    );
    Ok(Some(path))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let token = env("COVER_PROVER_TOKEN").context("Set COVER_PROVER_TOKEN")?;
    anyhow::ensure!(
        token.len() >= 32,
        "COVER_PROVER_TOKEN must have at least 32 characters"
    );
    let bin = absolute_file("OPENVM_PROVER_BIN")?;
    let cuda_bin = absolute_file("OPENVM_PROVER_BIN_CUDA")?;
    let config = absolute_file("OPENVM_PROVER_CONFIG")?.context(
        "Set OPENVM_PROVER_CONFIG to the worker configuration of the availability guest",
    )?;
    let bin = bin
        .or_else(|| cuda_bin.clone())
        .context("Set OPENVM_PROVER_BIN or OPENVM_PROVER_BIN_CUDA")?;
    let identity = configured_identity(&config)?;
    if let Some(pin) = env("COVER_EXE_COMMIT") {
        anyhow::ensure!(
            same_commit(&identity.app_exe_commit, &pin),
            "the worker configuration is for execution commitment {}, but COVER_EXE_COMMIT is {pin}",
            identity.app_exe_commit
        );
    }
    let jobs = PathBuf::from(env("COVER_JOBS_DIR").unwrap_or_else(|| "cover-jobs".to_owned()));
    let jobs = std::path::absolute(jobs)?;
    // Workers that a previous process left running are stopped first: two proofs do not fit.
    let work = jobs.join("work");
    clean_stale_work(&work)?;
    let timeout = Duration::from_secs(
        env("COVER_PROVE_TIMEOUT_SECS")
            .map(|value| value.parse())
            .transpose()
            .context("COVER_PROVE_TIMEOUT_SECS is not a number")?
            .unwrap_or(6 * 3_600),
    );
    let prover = WorkerProver {
        bin,
        cuda_bin,
        config,
        timeout,
        work_dir: work,
    };
    let store = Arc::new(JobStore::open(
        &jobs.join("jobs"),
        identity.clone(),
        service::DEFAULT_RETENTION,
    )?);
    let addr = env("COVER_PROVER_BIND_ADDR")
        .unwrap_or_else(|| "127.0.0.1:13152".to_owned())
        .parse()
        .context("COVER_PROVER_BIND_ADDR must be host:port")?;
    let max_bytes = env("COVER_MAX_REQUEST_BYTES")
        .map(|value| value.parse())
        .transpose()
        .context("COVER_MAX_REQUEST_BYTES is not a number")?
        .unwrap_or(service::DEFAULT_MAX_REQUEST_BYTES);
    let (server, bound) = service::serve(
        Shared::new(store, &token).with_max_request_bytes(max_bytes),
        Arc::new(prover),
        addr,
    )?;
    info!(
        "Proving the availability cover for execution commitment {} on {bound}",
        identity.app_exe_commit
    );
    server.await?;
    Ok(())
}
