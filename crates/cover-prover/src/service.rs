// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! The service on the prover machine: accepts the guest's input, proves it with the worker, one
//! job at a time, and serves the seal.
//!
//! Jobs are durable. Each lives in a directory of the jobs directory, named by the journal's digest
//! (`body.bin`, the journal followed by the input, `state.json`, `seal.bin`), so a restart finds
//! what was queued, proves what was interrupted again, and answers a repeated request for a
//! finished job with the seal it already holds. Files are synced, so a power loss does not leave a
//! state that names a file that is not there.
//!
//! The body of a submission is checked for the token before a byte of it is read, then streamed to
//! disk under a size limit and a limit on how many are in flight, so an unauthenticated caller costs
//! nothing and an authenticated one costs bounded memory.

use crate::{
    protocol::{Identity, JobStatus},
    Prover, JOURNAL_LEN,
};
use actix_web::{
    dev::Server, http::header, web, App, HttpRequest, HttpResponse, HttpServer, Responder,
};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io::Write,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, MutexGuard, PoisonError,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::AsyncWriteExt,
    sync::{Notify, Semaphore},
};
use tracing::{error, info, warn};

/// How long a finished or failed job is kept when nobody deletes it.
pub const DEFAULT_RETENTION: Duration = Duration::from_secs(14 * 24 * 3_600);
/// The most a request may carry. A round of 65,536 leaves is about 40 MB: a leaf item is under
/// 700 bytes with the bridge's 11-deep data-root proofs. 128 MiB leaves room for deeper proofs.
pub const DEFAULT_MAX_REQUEST_BYTES: usize = 128 * 1024 * 1024;
/// Jobs held at once, finished ones included until they are deleted or retired.
pub const DEFAULT_MAX_JOBS: usize = 16;
/// Uploads read at once.
pub const DEFAULT_MAX_UPLOADS: usize = 2;
/// A body that has not arrived within this long is dropped.
const UPLOAD_DEADLINE: Duration = Duration::from_secs(20 * 60);
/// Finished jobs are looked at for retirement this often.
const SWEEP_INTERVAL: Duration = Duration::from_secs(3_600);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
    /// The execution commitment of the worker that proved (or is proving) the job, recorded when
    /// proving starts: a seal is reported with the commitment it was made under, not the one the
    /// service has now.
    #[serde(default)]
    exe_commit: Option<String>,
    /// Seconds since the epoch.
    updated_at: u64,
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Write a file and its bytes to disk.
fn write_durable(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = std::fs::File::create(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Make the entries of a directory durable.
fn sync_dir(path: &Path) {
    if let Ok(dir) = std::fs::File::open(path) {
        let _ = dir.sync_all();
    }
}

/// Why a submission was not stored.
#[derive(Debug)]
pub enum SubmitError {
    /// The store holds as many jobs as it is allowed.
    Full,
    Other(anyhow::Error),
}

impl<E: Into<anyhow::Error>> From<E> for SubmitError {
    fn from(error: E) -> Self {
        Self::Other(error.into())
    }
}

/// The durable jobs.
pub struct JobStore {
    dir: PathBuf,
    identity: Identity,
    retention: Duration,
    max_jobs: usize,
    /// Serializes changes of a job's state.
    changes: Mutex<()>,
    wake: Notify,
    /// The job being proved, and what stops it.
    current: Mutex<Option<(String, Arc<Notify>)>>,
    uploads: AtomicU64,
}

impl JobStore {
    /// Open the jobs directory. A job that was proving when the last process stopped is queued
    /// again, jobs older than `retention` are removed, and what is not a job (an upload that was
    /// cut short, a stray file) is left out of the way.
    pub fn open(dir: &Path, identity: Identity, retention: Duration) -> anyhow::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let store = Self {
            dir: dir.to_owned(),
            identity,
            retention,
            max_jobs: DEFAULT_MAX_JOBS,
            changes: Mutex::default(),
            wake: Notify::new(),
            current: Mutex::default(),
            uploads: AtomicU64::new(0),
        };
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            let Some(name) = path
                .file_name()
                .and_then(|name| name.to_str())
                .map(str::to_owned)
            else {
                continue;
            };
            if path.is_file() {
                if name.starts_with("incoming-") {
                    let _ = std::fs::remove_file(&path);
                }
                continue;
            }
            match store.state(&name) {
                Ok(Some(State {
                    stage: Stage::Proving,
                    ..
                })) => store.set(&name, Stage::Queued, None, None)?,
                Ok(Some(_)) => {}
                // A directory without a readable state is a submission that was cut short.
                Ok(None) => {
                    let _ = std::fs::remove_dir_all(&path);
                }
                Err(error) => warn!("Skipping the unreadable job {name}: {error:#}"),
            }
        }
        store.sweep();
        Ok(store)
    }

    /// The most jobs held at once.
    pub fn with_max_jobs(mut self, max_jobs: usize) -> Self {
        self.max_jobs = max_jobs;
        self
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

    /// Record a job's stage. `exe_commit` is kept from the previous state when not given.
    fn set(
        &self,
        id: &str,
        stage: Stage,
        error: Option<String>,
        exe_commit: Option<String>,
    ) -> anyhow::Result<()> {
        let _changing = lock(&self.changes);
        let path = self.path(id);
        let exe_commit = match exe_commit {
            Some(commit) => Some(commit),
            None => self
                .state(id)
                .ok()
                .flatten()
                .and_then(|state| state.exe_commit),
        };
        let tmp = path.join("state.json.tmp");
        write_durable(
            &tmp,
            &serde_json::to_vec(&State {
                stage,
                error,
                exe_commit,
                updated_at: now(),
            })?,
        )?;
        std::fs::rename(tmp, path.join("state.json"))?;
        sync_dir(&path);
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
                app_exe_commit: state
                    .exe_commit
                    .unwrap_or_else(|| self.identity.app_exe_commit.clone()),
            },
        }))
    }

    /// A path for an upload in progress.
    fn incoming(&self) -> PathBuf {
        self.dir.join(format!(
            "incoming-{}-{}.part",
            std::process::id(),
            self.uploads.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn job_count(&self) -> usize {
        std::fs::read_dir(&self.dir)
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .filter(|entry| entry.path().is_dir())
                    .count()
            })
            .unwrap_or(usize::MAX)
    }

    /// Accept the job whose body (the journal and the input) is the file `body`, which the store
    /// takes. One that exists is left alone, except that a failed one gets the new body and is
    /// queued again: the stored input may be what failed.
    fn submit_file(&self, id: &str, body: &Path) -> Result<JobStatus, SubmitError> {
        match self.status(id)? {
            Some(JobStatus::Failed { .. }) => {
                let path = self.path(id);
                std::fs::rename(body, path.join("body.bin"))?;
                sync_dir(&path);
                self.set(id, Stage::Queued, None, None)?;
                self.wake.notify_one();
            }
            Some(_) => {
                let _ = std::fs::remove_file(body);
            }
            None => {
                if self.job_count() >= self.max_jobs {
                    self.sweep();
                }
                if self.job_count() >= self.max_jobs {
                    let _ = std::fs::remove_file(body);
                    return Err(SubmitError::Full);
                }
                let path = self.path(id);
                std::fs::create_dir_all(&path)?;
                std::fs::rename(body, path.join("body.bin"))?;
                sync_dir(&path);
                sync_dir(&self.dir);
                // The state is written last: a directory without one is not a job.
                self.set(id, Stage::Queued, None, None)?;
                self.wake.notify_one();
            }
        }
        Ok(self.status(id)?.expect("the job was just stored"))
    }

    /// Store a job from memory (the journal, then the input). The service itself streams.
    pub fn submit(&self, id: &str, journal: &[u8], input: &[u8]) -> Result<JobStatus, SubmitError> {
        let body = self.incoming();
        let mut bytes = journal.to_vec();
        bytes.extend_from_slice(input);
        write_durable(&body, &bytes)?;
        self.submit_file(id, &body)
    }

    /// Forget a job; one that is being proved is stopped, so that the prover is free for the next.
    pub fn remove(&self, id: &str) -> anyhow::Result<()> {
        if let Some((current, cancel)) = lock(&self.current).as_ref() {
            if current == id {
                cancel.notify_one();
            }
        }
        let _changing = lock(&self.changes);
        match std::fs::remove_dir_all(self.path(id)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    /// Retire the finished and failed jobs that nobody deleted within the retention.
    pub fn sweep(&self) {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return;
        };
        for entry in entries.filter_map(Result::ok) {
            let path = entry.path();
            let Some(id) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if !path.is_dir() {
                continue;
            }
            if let Ok(Some(State {
                stage: Stage::Done | Stage::Failed,
                updated_at,
                ..
            })) = self.state(id)
            {
                if now().saturating_sub(updated_at) > self.retention.as_secs() {
                    let _ = std::fs::remove_dir_all(&path);
                }
            }
        }
    }

    /// The oldest queued job. An entry that is not a job, or whose state cannot be read, is skipped:
    /// one bad entry must not stop the queue.
    fn next_queued(&self) -> anyhow::Result<Option<String>> {
        let mut oldest: Option<(u64, String)> = None;
        for entry in std::fs::read_dir(&self.dir)? {
            let Ok(entry) = entry else {
                continue;
            };
            let Some(id) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if !entry.path().is_dir() {
                continue;
            }
            if let Ok(Some(State {
                stage: Stage::Queued,
                updated_at,
                ..
            })) = self.state(&id)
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
        let mut swept = Instant::now();
        loop {
            if swept.elapsed() >= SWEEP_INTERVAL {
                self.sweep();
                swept = Instant::now();
            }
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
        let body = match std::fs::read(path.join("body.bin")) {
            Ok(body) => body,
            // Deleted since it was found.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                // A job without a body cannot be proved, and would be found again at once.
                self.set(
                    id,
                    Stage::Failed,
                    Some(format!("the body cannot be read: {error}")),
                    None,
                )?;
                return Ok(());
            }
        };
        let Some((journal, input)) = body.split_first_chunk::<JOURNAL_LEN>() else {
            self.set(
                id,
                Stage::Failed,
                Some("the stored body is too short".to_owned()),
                None,
            )?;
            return Ok(());
        };
        let (journal, input) = (*journal, input.to_vec());
        drop(body);
        let cancel = Arc::new(Notify::new());
        *lock(&self.current) = Some((id.to_owned(), Arc::clone(&cancel)));
        if self
            .set(
                id,
                Stage::Proving,
                None,
                Some(self.identity.app_exe_commit.clone()),
            )
            .is_err()
        {
            *lock(&self.current) = None;
            return Ok(());
        }
        info!("Proving job {id} ({} bytes of input)", input.len());
        let outcome = tokio::select! {
            outcome = prover.prove(input, journal) => Some(outcome),
            () = cancel.notified() => None,
        };
        *lock(&self.current) = None;
        let Some(outcome) = outcome else {
            info!("Job {id} was deleted while proving; its worker is stopped");
            return Ok(());
        };
        // The job may have been deleted just as it finished.
        if !path.exists() {
            return Ok(());
        }
        match outcome {
            Ok(seal) if !seal.is_empty() => {
                write_durable(&path.join("seal.bin"), &seal)?;
                sync_dir(&path);
                self.set(id, Stage::Done, None, None)?;
                info!("Job {id} is proved");
            }
            other => {
                let reason = match other {
                    Ok(_) => "the worker returned an empty seal".to_owned(),
                    Err(error) => format!("{error:#}"),
                };
                warn!("Job {id} failed: {reason}");
                self.set(id, Stage::Failed, Some(reason), None)?;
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
    max_request_bytes: usize,
    /// Uploads being read.
    uploads: Semaphore,
}

impl Shared {
    pub fn new(store: Arc<JobStore>, token: &str) -> Self {
        Self {
            store,
            token: Sha256::digest(token.as_bytes()).into(),
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            uploads: Semaphore::new(DEFAULT_MAX_UPLOADS),
        }
    }

    /// The most bytes a submission may carry.
    pub fn with_max_request_bytes(mut self, max_request_bytes: usize) -> Self {
        self.max_request_bytes = max_request_bytes;
        self
    }

    /// The most submissions read at once.
    pub fn with_max_uploads(mut self, max_uploads: usize) -> Self {
        self.uploads = Semaphore::new(max_uploads);
        self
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

/// Stream a body to `path`, at most `limit` bytes. Returns the length, or `None` when it is longer.
async fn receive(
    mut body: web::Payload,
    path: &Path,
    limit: usize,
) -> anyhow::Result<Option<usize>> {
    let mut file = tokio::fs::File::create(path).await?;
    let mut length = 0usize;
    while let Some(chunk) = body.next().await {
        let chunk = chunk.map_err(|error| anyhow::anyhow!("the body cannot be read: {error}"))?;
        length += chunk.len();
        if length > limit {
            return Ok(None);
        }
        file.write_all(&chunk).await?;
    }
    file.sync_all().await?;
    Ok(Some(length))
}

async fn put_job(
    request: HttpRequest,
    id: web::Path<String>,
    body: web::Payload,
    shared: web::Data<Shared>,
) -> impl Responder {
    // Before a byte of the body is read.
    if !shared.authorized(&request) {
        return unauthorized();
    }
    if !valid_id(&id) {
        return HttpResponse::BadRequest().body("a job id is the hex SHA-256 of its journal");
    }
    let too_large = || {
        HttpResponse::PayloadTooLarge().body(format!(
            "a submission is at most {} bytes",
            shared.max_request_bytes
        ))
    };
    if request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
        .is_some_and(|length| length > shared.max_request_bytes)
    {
        return too_large();
    }
    // A job that is held is answered without its body, which the client does not send.
    match shared.store.status(&id) {
        Ok(Some(status @ JobStatus::Done { .. })) => return HttpResponse::Ok().json(status),
        Ok(Some(status)) if !matches!(status, JobStatus::Failed { .. }) => {
            return HttpResponse::Accepted().json(status)
        }
        Ok(_) => {}
        Err(error) => {
            error!("Could not read job {}: {error:#}", id.as_str());
            return HttpResponse::InternalServerError().finish();
        }
    }
    let Ok(_permit) = shared.uploads.try_acquire() else {
        return HttpResponse::TooManyRequests()
            .insert_header((header::RETRY_AFTER, "60"))
            .body("other submissions are being received; try again shortly");
    };
    let incoming = shared.store.incoming();
    let received = tokio::time::timeout(
        UPLOAD_DEADLINE,
        receive(body, &incoming, shared.max_request_bytes),
    )
    .await;
    let length = match received {
        Ok(Ok(Some(length))) => length,
        Ok(Ok(None)) => {
            let _ = std::fs::remove_file(&incoming);
            return too_large();
        }
        Ok(Err(error)) => {
            let _ = std::fs::remove_file(&incoming);
            warn!("Could not receive job {}: {error:#}", id.as_str());
            return HttpResponse::BadRequest().body("the body could not be received");
        }
        Err(_) => {
            let _ = std::fs::remove_file(&incoming);
            return HttpResponse::RequestTimeout().finish();
        }
    };
    // The journal leads the body, and its digest is the job's name.
    let mut journal = [0u8; JOURNAL_LEN];
    let leads = length > JOURNAL_LEN
        && std::fs::File::open(&incoming)
            .and_then(|mut file| std::io::Read::read_exact(&mut file, &mut journal))
            .is_ok();
    if !leads || hex::encode(Sha256::digest(journal)) != *id {
        let _ = std::fs::remove_file(&incoming);
        return HttpResponse::BadRequest().body(
            "the body is the journal followed by the input, and the id is the journal's SHA-256",
        );
    }
    match shared.store.submit_file(&id, &incoming) {
        Ok(status @ JobStatus::Done { .. }) => HttpResponse::Ok().json(status),
        Ok(status) => HttpResponse::Accepted().json(status),
        Err(SubmitError::Full) => {
            warn!("Refusing job {}: the store is full", id.as_str());
            HttpResponse::ServiceUnavailable().body("the prover holds as many jobs as it may")
        }
        Err(SubmitError::Other(error)) => {
            let _ = std::fs::remove_file(&incoming);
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
) -> anyhow::Result<(Server, SocketAddr)> {
    tokio::spawn(Arc::clone(&shared.store).run(prover));
    let shared = web::Data::new(shared);
    let server = HttpServer::new(move || {
        App::new()
            .app_data(shared.clone())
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
