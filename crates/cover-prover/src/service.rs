// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! The service on the prover machine: accepts the guest's input, proves it with the worker, one
//! job at a time, and serves the seal.
//!
//! Jobs are durable. Each lives in a directory of the jobs directory, named by the journal's digest
//! (`input.bin`, `journal.bin`, `state.json`, `seal.bin`), so a restart finds what was queued,
//! proves what was interrupted again, and answers a repeated request for a finished job with the seal
//! it already holds.

use crate::{
    protocol::{Identity, JobStatus},
    Prover, JOURNAL_LEN,
};
use actix_web::{
    dev::Server, http::header, web, App, HttpRequest, HttpResponse, HttpServer, Responder,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};
use tokio::sync::Notify;
use tracing::{error, info, warn};

/// How long a finished or failed job is kept when nobody deletes it.
pub const DEFAULT_RETENTION: Duration = Duration::from_secs(14 * 24 * 3_600);
/// The most a request may carry: the journal and the input of a round of 65,536 leaves.
pub const DEFAULT_MAX_REQUEST_BYTES: usize = 512 * 1024 * 1024;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Stage {
    Queued,
    Proving,
    Done,
    Failed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct State {
    stage: Stage,
    error: Option<String>,
    /// Seconds since the epoch.
    updated_at: u64,
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// The durable jobs.
pub struct JobStore {
    dir: PathBuf,
    identity: Identity,
    /// Serializes changes of a job's state.
    changes: Mutex<()>,
    wake: Notify,
}

impl JobStore {
    /// Open the jobs directory. A job that was proving when the last process stopped is queued
    /// again, and jobs older than `retention` are removed.
    pub fn open(dir: &Path, identity: Identity, retention: Duration) -> anyhow::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let store = Self {
            dir: dir.to_owned(),
            identity,
            changes: Mutex::default(),
            wake: Notify::new(),
        };
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            let Some(id) = path
                .file_name()
                .and_then(|name| name.to_str())
                .map(str::to_owned)
            else {
                continue;
            };
            match store.state(&id) {
                Ok(Some(state)) if now().saturating_sub(state.updated_at) > retention.as_secs() => {
                    let _ = std::fs::remove_dir_all(&path);
                }
                Ok(Some(State {
                    stage: Stage::Proving,
                    ..
                })) => store.set(&id, Stage::Queued, None)?,
                Ok(Some(_)) => {}
                // A directory without a readable state is a submission that was cut short.
                Err(_) | Ok(None) => {
                    let _ = std::fs::remove_dir_all(&path);
                }
            }
        }
        Ok(store)
    }

    fn path(&self, id: &str) -> PathBuf {
        self.dir.join(id)
    }

    fn state(&self, id: &str) -> anyhow::Result<Option<State>> {
        match std::fs::read(self.path(id).join("state.json")) {
            Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    fn set(&self, id: &str, stage: Stage, error: Option<String>) -> anyhow::Result<()> {
        let _changing = lock(&self.changes);
        let path = self.path(id);
        let tmp = path.join("state.json.tmp");
        std::fs::write(
            &tmp,
            serde_json::to_vec(&State {
                stage,
                error,
                updated_at: now(),
            })?,
        )?;
        std::fs::rename(tmp, path.join("state.json"))?;
        Ok(())
    }

    /// The status of a job, or `None` for one this store does not hold.
    pub fn status(&self, id: &str) -> anyhow::Result<Option<JobStatus>> {
        let Some(state) = self.state(id)? else {
            return Ok(None);
        };
        Ok(Some(match state.stage {
            Stage::Queued => JobStatus::Queued,
            Stage::Proving => JobStatus::Proving,
            Stage::Failed => JobStatus::Failed {
                error: state.error.unwrap_or_default(),
            },
            Stage::Done => JobStatus::Done {
                seal: format!(
                    "0x{}",
                    hex::encode(std::fs::read(self.path(id).join("seal.bin"))?)
                ),
                app_exe_commit: self.identity.app_exe_commit.clone(),
            },
        }))
    }

    /// Accept a job. One that exists is left alone, except that a failed one is queued again.
    pub fn submit(&self, id: &str, journal: &[u8], input: &[u8]) -> anyhow::Result<JobStatus> {
        match self.status(id)? {
            Some(JobStatus::Failed { .. }) => {
                self.set(id, Stage::Queued, None)?;
                self.wake.notify_one();
            }
            Some(_) => {}
            None => {
                let path = self.path(id);
                std::fs::create_dir_all(&path)?;
                std::fs::write(path.join("journal.bin"), journal)?;
                std::fs::write(path.join("input.bin"), input)?;
                // The state is written last: a directory without one is not a job.
                self.set(id, Stage::Queued, None)?;
                self.wake.notify_one();
            }
        }
        Ok(self.status(id)?.expect("the job was just stored"))
    }

    pub fn remove(&self, id: &str) -> anyhow::Result<()> {
        let _changing = lock(&self.changes);
        match std::fs::remove_dir_all(self.path(id)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    /// The oldest queued job.
    fn next_queued(&self) -> anyhow::Result<Option<String>> {
        let mut oldest: Option<(u64, String)> = None;
        for entry in std::fs::read_dir(&self.dir)? {
            let entry = entry?;
            let Some(id) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if let Some(State {
                stage: Stage::Queued,
                updated_at,
                ..
            }) = self.state(&id)?
            {
                if oldest.as_ref().is_none_or(|(at, _)| updated_at < *at) {
                    oldest = Some((updated_at, id));
                }
            }
        }
        Ok(oldest.map(|(_, id)| id))
    }

    /// Prove the queued jobs one at a time, for as long as the store lives.
    async fn run(self: Arc<Self>, prover: Arc<dyn Prover>) {
        loop {
            match self.next_queued() {
                Ok(Some(id)) => {
                    if let Err(error) = self.prove(&id, prover.as_ref()).await {
                        error!("Job {id} could not be recorded: {error:#}");
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    }
                }
                Ok(None) => {
                    // A job can be stored between the scan and the wait, so the wait is bounded.
                    let _ =
                        tokio::time::timeout(Duration::from_secs(30), self.wake.notified()).await;
                }
                Err(error) => {
                    error!("Could not read the jobs: {error:#}");
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        }
    }

    async fn prove(&self, id: &str, prover: &dyn Prover) -> anyhow::Result<()> {
        let path = self.path(id);
        let journal: [u8; JOURNAL_LEN] = std::fs::read(path.join("journal.bin"))?
            .try_into()
            .map_err(|_| anyhow::anyhow!("the stored journal has the wrong length"))?;
        let input = std::fs::read(path.join("input.bin"))?;
        self.set(id, Stage::Proving, None)?;
        info!("Proving job {id} ({} bytes of input)", input.len());
        match prover.prove(input, journal).await {
            Ok(seal) if !seal.is_empty() => {
                std::fs::write(path.join("seal.bin"), seal)?;
                self.set(id, Stage::Done, None)?;
                info!("Job {id} is proved");
            }
            other => {
                let reason = match other {
                    Ok(_) => "the worker returned an empty seal".to_owned(),
                    Err(error) => format!("{error:#}"),
                };
                warn!("Job {id} failed: {reason}");
                self.set(id, Stage::Failed, Some(reason))?;
            }
        }
        Ok(())
    }
}

/// What the routes need.
pub struct Shared {
    pub store: Arc<JobStore>,
    /// SHA-256 of the bearer token.
    token: [u8; 32],
}

impl Shared {
    pub fn new(store: Arc<JobStore>, token: &str) -> Self {
        Self {
            store,
            token: Sha256::digest(token.as_bytes()).into(),
        }
    }

    fn authorized(&self, request: &HttpRequest) -> bool {
        let Some(presented) = request
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
        else {
            return false;
        };
        // Compared as digests, byte by byte without an early exit.
        let presented: [u8; 32] = Sha256::digest(presented.as_bytes()).into();
        presented
            .iter()
            .zip(&self.token)
            .fold(0u8, |difference, (a, b)| difference | (a ^ b))
            == 0
    }
}

fn unauthorized() -> HttpResponse {
    HttpResponse::Unauthorized()
        .insert_header((header::WWW_AUTHENTICATE, "Bearer"))
        .finish()
}

fn valid_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

async fn health() -> impl Responder {
    HttpResponse::Ok().body("ok")
}

async fn identity(request: HttpRequest, shared: web::Data<Shared>) -> impl Responder {
    if !shared.authorized(&request) {
        return unauthorized();
    }
    HttpResponse::Ok().json(&shared.store.identity)
}

async fn get_job(
    request: HttpRequest,
    id: web::Path<String>,
    shared: web::Data<Shared>,
) -> impl Responder {
    if !shared.authorized(&request) {
        return unauthorized();
    }
    if !valid_id(&id) {
        return HttpResponse::BadRequest().body("a job id is the hex SHA-256 of its journal");
    }
    match shared.store.status(&id) {
        Ok(Some(status)) => HttpResponse::Ok().json(status),
        Ok(None) => HttpResponse::NotFound().finish(),
        Err(error) => {
            error!("Could not read job {}: {error:#}", id.as_str());
            HttpResponse::InternalServerError().finish()
        }
    }
}

async fn put_job(
    request: HttpRequest,
    id: web::Path<String>,
    body: web::Bytes,
    shared: web::Data<Shared>,
) -> impl Responder {
    if !shared.authorized(&request) {
        return unauthorized();
    }
    if body.len() <= JOURNAL_LEN {
        return HttpResponse::BadRequest().body("the body is the journal followed by the input");
    }
    let (journal, input) = body.split_at(JOURNAL_LEN);
    if !valid_id(&id) || hex::encode(Sha256::digest(journal)) != *id {
        return HttpResponse::BadRequest().body("the job id is not the SHA-256 of the journal");
    }
    match shared.store.submit(&id, journal, input) {
        Ok(status @ JobStatus::Done { .. }) => HttpResponse::Ok().json(status),
        Ok(status) => HttpResponse::Accepted().json(status),
        Err(error) => {
            error!("Could not store job {}: {error:#}", id.as_str());
            HttpResponse::InternalServerError().finish()
        }
    }
}

async fn delete_job(
    request: HttpRequest,
    id: web::Path<String>,
    shared: web::Data<Shared>,
) -> impl Responder {
    if !shared.authorized(&request) {
        return unauthorized();
    }
    if !valid_id(&id) {
        return HttpResponse::BadRequest().finish();
    }
    match shared.store.remove(&id) {
        Ok(()) => HttpResponse::NoContent().finish(),
        Err(error) => {
            error!("Could not remove job {}: {error:#}", id.as_str());
            HttpResponse::InternalServerError().finish()
        }
    }
}

/// Start proving the store's jobs with `prover`, and serve them on `addr`. Returns the server to
/// run, and the address it is bound to.
pub fn serve(
    shared: Shared,
    prover: Arc<dyn Prover>,
    addr: SocketAddr,
    max_request_bytes: usize,
) -> anyhow::Result<(Server, SocketAddr)> {
    tokio::spawn(Arc::clone(&shared.store).run(prover));
    let shared = web::Data::new(shared);
    let server = HttpServer::new(move || {
        App::new()
            .app_data(shared.clone())
            .app_data(web::PayloadConfig::new(max_request_bytes))
            .route("/health", web::get().to(health))
            .route("/cover/identity", web::get().to(identity))
            .route("/cover/jobs/{id}", web::get().to(get_job))
            .route("/cover/jobs/{id}", web::put().to(put_job))
            .route("/cover/jobs/{id}", web::delete().to(delete_job))
    })
    .bind(addr)?;
    let bound = server
        .addrs()
        .first()
        .copied()
        .ok_or_else(|| anyhow::anyhow!("the server is bound to no address"))?;
    Ok((server.run(), bound))
}
