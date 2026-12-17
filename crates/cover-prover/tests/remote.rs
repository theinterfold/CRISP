// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! The service and its client over real HTTP on a loopback port, with a stub in place of the worker.

use async_trait::async_trait;
use crisp_cover_prover::{
    client::{is_safe_url, RemoteProver},
    protocol::{job_body, job_id, Identity, JobStatus},
    service::{self, JobStore, Shared},
    Prover, JOURNAL_LEN,
};
use std::{
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::sync::Notify;

const TOKEN: &str = "0123456789abcdef0123456789abcdef";
const EXE: &str = "0x008ad1f280adcb042c24fc07c8f28da235f010c3425b6a6bd7be934216c9ee4e";

#[derive(Default)]
struct StubWorker {
    calls: AtomicUsize,
    fail_next: AtomicUsize,
    gate: Mutex<Option<Arc<Notify>>>,
    entered: Notify,
    /// The inputs it was given, newest last.
    inputs: Mutex<Vec<Vec<u8>>>,
    /// Proofs that were abandoned while running.
    abandoned: AtomicUsize,
}

struct Abandoned<'a>(&'a AtomicUsize, bool);

impl Drop for Abandoned<'_> {
    fn drop(&mut self) {
        if self.1 {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
}

#[async_trait]
impl Prover for StubWorker {
    async fn prove(&self, input: Vec<u8>, journal: [u8; JOURNAL_LEN]) -> anyhow::Result<Vec<u8>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inputs.lock().unwrap().push(input.clone());
        let mut abandoned = Abandoned(&self.abandoned, true);
        let gate = self.gate.lock().unwrap().clone();
        if let Some(gate) = gate {
            self.entered.notify_one();
            gate.notified().await;
        }
        abandoned.1 = false;
        if self.fail_next.load(Ordering::SeqCst) > 0 {
            self.fail_next.fetch_sub(1, Ordering::SeqCst);
            anyhow::bail!("out of memory");
        }
        // The seal depends on both, so a test can tell what was proved.
        let mut seal = journal.to_vec();
        seal.extend_from_slice(&(input.len() as u64).to_be_bytes());
        Ok(seal)
    }
}

fn identity() -> Identity {
    Identity {
        app_exe_commit: EXE.to_owned(),
        app_vm_commit: "0x00aa".to_owned(),
    }
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("cover-prover-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// A service over `dir`, and its address.
fn start(dir: &Path, worker: &Arc<StubWorker>) -> String {
    start_with(dir, worker, |shared| shared)
}

fn start_with(
    dir: &Path,
    worker: &Arc<StubWorker>,
    configure: impl FnOnce(Shared) -> Shared,
) -> String {
    let store = Arc::new(JobStore::open(dir, identity(), service::DEFAULT_RETENTION).unwrap());
    let shared = configure(Shared::new(store, TOKEN));
    let (server, addr) = service::serve(
        shared,
        Arc::clone(worker) as Arc<dyn Prover>,
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    tokio::spawn(server);
    format!("http://{addr}")
}

fn client(url: &str, token: &str, exe: &str) -> RemoteProver {
    RemoteProver::new(
        url,
        token,
        exe,
        Duration::from_millis(20),
        Duration::from_secs(20),
    )
    .unwrap()
}

fn journal(tag: u8) -> [u8; JOURNAL_LEN] {
    [tag; JOURNAL_LEN]
}

#[actix_web::test]
async fn a_job_is_proved_and_its_seal_returned() {
    let dir = temp_dir("happy");
    let worker = Arc::new(StubWorker::default());
    let url = start(&dir, &worker);
    let prover = client(&url, TOKEN, EXE);
    assert_eq!(prover.identity().await.unwrap(), identity());

    let seal = prover.prove(vec![7; 1000], journal(1)).await.unwrap();

    let mut expected = journal(1).to_vec();
    expected.extend_from_slice(&1000u64.to_be_bytes());
    assert_eq!(seal, expected);
    assert_eq!(worker.calls.load(Ordering::SeqCst), 1);
    // The service keeps the job until the caller has stored the seal and releases it.
    let get = || async {
        reqwest::Client::new()
            .get(format!("{url}/cover/jobs/{}", job_id(&journal(1))))
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap()
            .status()
    };
    assert_eq!(get().await, 200);
    prover.release(&journal(1)).await;
    assert_eq!(get().await, 404);
}

/// A server that stopped while its proof ran asks again for the same job and finds it proving: the
/// worker is not started twice.
#[actix_web::test]
async fn a_repeated_request_for_a_running_job_does_not_prove_again() {
    let dir = temp_dir("repeat");
    let worker = Arc::new(StubWorker::default());
    let gate = Arc::new(Notify::new());
    *worker.gate.lock().unwrap() = Some(Arc::clone(&gate));
    let url = start(&dir, &worker);

    let first = {
        let prover = client(&url, TOKEN, EXE);
        tokio::spawn(async move { prover.prove(vec![1; 64], journal(2)).await })
    };
    worker.entered.notified().await;
    // The first server crashes.
    first.abort();
    let second = {
        let prover = client(&url, TOKEN, EXE);
        tokio::spawn(async move { prover.prove(vec![1; 64], journal(2)).await })
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    gate.notify_one();

    assert!(second.await.unwrap().is_ok());
    assert_eq!(worker.calls.load(Ordering::SeqCst), 1);
}

/// What the service held survives its restart: a finished job answers without a proof, and one that
/// was interrupted is proved again, once.
#[actix_web::test]
async fn jobs_survive_a_restart_of_the_service() {
    let dir = temp_dir("restart");
    let worker = Arc::new(StubWorker::default());
    let url = start(&dir, &worker);
    let http = reqwest::Client::new();
    let put = |url: &str, journal: [u8; JOURNAL_LEN]| {
        http.put(format!("{url}/cover/jobs/{}", job_id(&journal)))
            .bearer_auth(TOKEN)
            .body(job_body(&journal, &[9; 32]))
            .send()
    };
    assert!(put(&url, journal(3)).await.unwrap().status().is_success());
    for _ in 0..200 {
        let status: JobStatus = http
            .get(format!("{url}/cover/jobs/{}", job_id(&journal(3))))
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if matches!(status, JobStatus::Done { .. }) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(worker.calls.load(Ordering::SeqCst), 1);
    // A job that was proving when the process stopped.
    let interrupted = job_id(&journal(4));
    let path = dir.join(&interrupted);
    std::fs::create_dir_all(&path).unwrap();
    std::fs::write(path.join("body.bin"), job_body(&journal(4), &[1; 8])).unwrap();
    std::fs::write(
        path.join("state.json"),
        r#"{"stage":"proving","error":null,"updated_at":4000000000}"#,
    )
    .unwrap();

    let restarted = Arc::new(StubWorker::default());
    let url = start(&dir, &restarted);
    let status: JobStatus = http
        .get(format!("{url}/cover/jobs/{}", job_id(&journal(3))))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(matches!(status, JobStatus::Done { .. }));
    for _ in 0..200 {
        if restarted.calls.load(Ordering::SeqCst) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    // Only the interrupted job was proved, and once.
    assert_eq!(restarted.calls.load(Ordering::SeqCst), 1);
}

#[actix_web::test]
async fn a_failed_job_is_reported_and_proved_again_on_the_next_request() {
    let dir = temp_dir("failed");
    let worker = Arc::new(StubWorker::default());
    worker.fail_next.store(1, Ordering::SeqCst);
    let url = start(&dir, &worker);
    let prover = client(&url, TOKEN, EXE);

    let error = prover.prove(vec![5; 16], journal(5)).await.unwrap_err();
    assert!(error.to_string().contains("out of memory"), "{error:#}");

    assert!(prover.prove(vec![5; 16], journal(5)).await.is_ok());
    assert_eq!(worker.calls.load(Ordering::SeqCst), 2);
}

#[actix_web::test]
async fn requests_need_the_token_and_a_job_id_that_names_its_journal() {
    let dir = temp_dir("auth");
    let worker = Arc::new(StubWorker::default());
    let url = start(&dir, &worker);
    let http = reqwest::Client::new();

    assert_eq!(
        http.get(format!("{url}/health"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    for path in [
        "cover/identity",
        &format!("cover/jobs/{}", job_id(&journal(6))),
    ] {
        let none = http.get(format!("{url}/{path}")).send().await.unwrap();
        assert_eq!(none.status(), 401, "{path}");
        let wrong = http
            .get(format!("{url}/{path}"))
            .bearer_auth("not-the-token-not-the-token-not-it")
            .send()
            .await
            .unwrap();
        assert_eq!(wrong.status(), 401, "{path}");
    }
    let error = client(&url, "not-the-token-not-the-token-not-it", EXE)
        .prove(vec![1; 8], journal(6))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("refused the token"), "{error:#}");
    assert!(http
        .put(format!("{url}/cover/jobs/{}", job_id(&journal(6))))
        .body(job_body(&journal(6), &[1]))
        .send()
        .await
        .unwrap()
        .status()
        .is_client_error());
    assert_eq!(worker.calls.load(Ordering::SeqCst), 0);

    // The id must be the digest of the journal in the body.
    let mismatch = http
        .put(format!("{url}/cover/jobs/{}", job_id(&journal(7))))
        .bearer_auth(TOKEN)
        .body(job_body(&journal(6), &[1]))
        .send()
        .await
        .unwrap();
    assert_eq!(mismatch.status(), 400);
    let short = http
        .put(format!("{url}/cover/jobs/{}", job_id(&journal(6))))
        .bearer_auth(TOKEN)
        .body(journal(6).to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(short.status(), 400);
    assert_eq!(worker.calls.load(Ordering::SeqCst), 0);
}

/// A seal made for another guest than the release pins is refused, not used.
#[actix_web::test]
async fn a_seal_for_another_execution_commitment_is_refused() {
    let dir = temp_dir("identity");
    let worker = Arc::new(StubWorker::default());
    let url = start(&dir, &worker);
    let other = format!("0x{}", "cd".repeat(32));

    let error = client(&url, TOKEN, &other)
        .prove(vec![1; 8], journal(8))
        .await
        .unwrap_err();

    assert!(error.to_string().contains("pins"), "{error:#}");
}

fn raw_put(url: &str, tag: u8, input: &[u8], token: Option<&str>) -> reqwest::RequestBuilder {
    let request = reqwest::Client::new()
        .put(format!("{url}/cover/jobs/{}", job_id(&journal(tag))))
        .body(job_body(&journal(tag), input));
    match token {
        Some(token) => request.bearer_auth(token),
        None => request,
    }
}

/// The token is checked before the body is read, a body over the limit is refused and leaves
/// nothing behind, and only a few bodies are read at once.
#[actix_web::test]
async fn bodies_are_read_only_for_the_token_and_within_limits() {
    let dir = temp_dir("limits");
    let worker = Arc::new(StubWorker::default());
    let url = start_with(&dir, &worker, |shared| {
        shared.with_max_request_bytes(10_000).with_max_uploads(1)
    });
    let leftovers = || {
        std::fs::read_dir(&dir)
            .unwrap()
            .filter(|entry| {
                entry
                    .as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with("incoming-")
            })
            .count()
    };

    // No token: refused without a job or a file, whatever the size.
    assert_eq!(
        raw_put(&url, 10, &vec![1; 50_000], None)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(leftovers(), 0);
    // A declared length over the limit, and a body that is over it without saying so.
    let large = raw_put(&url, 10, &vec![1; 50_000], Some(TOKEN))
        .send()
        .await
        .unwrap();
    assert_eq!(large.status(), 413);
    assert_eq!(leftovers(), 0);
    let chunks =
        futures_util::stream::iter((0..20).map(|_| Ok::<_, std::io::Error>(bytes_of(1000))));
    let streamed = reqwest::Client::new()
        .put(format!("{url}/cover/jobs/{}", job_id(&journal(10))))
        .bearer_auth(TOKEN)
        .body(reqwest::Body::wrap_stream(chunks))
        .send()
        .await
        .unwrap();
    assert_eq!(streamed.status(), 413);
    assert_eq!(leftovers(), 0);
    assert_eq!(worker.calls.load(Ordering::SeqCst), 0);

    // One body at a time: a second, while the first is still arriving, is turned away.
    let slow = futures_util::stream::unfold(0, |step| async move {
        if step == 0 {
            tokio::time::sleep(Duration::from_millis(600)).await;
        }
        (step < 2).then(|| (Ok::<_, std::io::Error>(bytes_of(200)), step + 1))
    });
    let first = tokio::spawn({
        let url = url.clone();
        async move {
            reqwest::Client::new()
                .put(format!("{url}/cover/jobs/{}", job_id(&journal(11))))
                .bearer_auth(TOKEN)
                .body(reqwest::Body::wrap_stream(slow))
                .send()
                .await
                .unwrap()
                .status()
        }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    let second = raw_put(&url, 12, &[1; 100], Some(TOKEN))
        .send()
        .await
        .unwrap();
    assert_eq!(second.status(), 429);
    // Its body was not a journal, so the first is refused too; what matters is that it was read.
    assert!(first.await.unwrap().is_client_error());
}

fn bytes_of(length: usize) -> Vec<u8> {
    vec![0; length]
}

/// A failed job that is sent again with a good input proves the new input, not the stored one.
#[actix_web::test]
async fn a_resubmission_after_a_failure_replaces_the_input() {
    let dir = temp_dir("replace");
    let worker = Arc::new(StubWorker::default());
    worker.fail_next.store(1, Ordering::SeqCst);
    let url = start(&dir, &worker);
    let prover = client(&url, TOKEN, EXE);

    assert!(prover.prove(vec![0xbb; 10], journal(13)).await.is_err());
    assert!(prover.prove(vec![0xaa; 20], journal(13)).await.is_ok());

    let inputs = worker.inputs.lock().unwrap().clone();
    assert_eq!(inputs, vec![vec![0xbb; 10], vec![0xaa; 20]]);
}

/// Deleting a job that is being proved stops its worker, and the next job runs.
#[actix_web::test]
async fn deleting_a_running_job_frees_the_prover() {
    let dir = temp_dir("cancel");
    let worker = Arc::new(StubWorker::default());
    let gate = Arc::new(Notify::new());
    *worker.gate.lock().unwrap() = Some(Arc::clone(&gate));
    let url = start(&dir, &worker);
    let http = reqwest::Client::new();
    assert!(raw_put(&url, 14, &[1; 8], Some(TOKEN))
        .send()
        .await
        .unwrap()
        .status()
        .is_success());
    worker.entered.notified().await;
    assert!(raw_put(&url, 15, &[2; 8], Some(TOKEN))
        .send()
        .await
        .unwrap()
        .status()
        .is_success());

    http.delete(format!("{url}/cover/jobs/{}", job_id(&journal(14))))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap();
    worker.entered.notified().await;

    assert_eq!(
        worker.abandoned.load(Ordering::SeqCst),
        1,
        "the first proof was dropped"
    );
    assert_eq!(worker.calls.load(Ordering::SeqCst), 2, "the next job runs");
    gate.notify_one();
}

/// A stray file or a job with an unreadable state does not stop the queue, and the store holds no
/// more jobs than it is allowed.
#[actix_web::test]
async fn bad_entries_are_skipped_and_the_number_of_jobs_is_bounded() {
    let dir = temp_dir("stray");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("README"), b"not a job").unwrap();
    let bad = dir.join("a".repeat(64));
    std::fs::create_dir_all(&bad).unwrap();
    std::fs::write(bad.join("state.json"), b"{").unwrap();
    let worker = Arc::new(StubWorker::default());
    let store = Arc::new(
        JobStore::open(&dir, identity(), service::DEFAULT_RETENTION)
            .unwrap()
            .with_max_jobs(3),
    );
    let (server, addr) = service::serve(
        Shared::new(store, TOKEN),
        Arc::clone(&worker) as Arc<dyn Prover>,
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    tokio::spawn(server);
    let url = format!("http://{addr}");
    let prover = client(&url, TOKEN, EXE);

    // The stray entries count as no job, but a bad one is a directory: two more fit.
    assert!(prover.prove(vec![1; 8], journal(16)).await.is_ok());
    let held = |tag: u8| raw_put(&url, tag, &[1; 8], Some(TOKEN)).send();
    assert!(held(17).await.unwrap().status().is_success());
    // The finished job was deleted by the client; the bad directory and these two fill the store.
    assert_eq!(held(18).await.unwrap().status(), 503);
}

/// The commitment a seal is reported with is the one recorded when proving started.
#[actix_web::test]
async fn the_execution_commitment_is_recorded_when_proving_starts() {
    let dir = temp_dir("commit");
    let worker = Arc::new(StubWorker::default());
    let url = start(&dir, &worker);
    assert!(client(&url, TOKEN, EXE)
        .prove(vec![1; 8], journal(19))
        .await
        .is_ok());
    // Restarted under another configuration: a job the old one proved keeps the old commitment.
    let id = job_id(&journal(20));
    let path = dir.join(&id);
    std::fs::create_dir_all(&path).unwrap();
    std::fs::write(path.join("body.bin"), job_body(&journal(20), &[1; 8])).unwrap();
    std::fs::write(path.join("seal.bin"), [9; 4]).unwrap();
    std::fs::write(
        path.join("state.json"),
        format!(
            r#"{{"stage":"done","error":null,"exe_commit":"0x{}","updated_at":4000000000}}"#,
            "11".repeat(32)
        ),
    )
    .unwrap();
    let restarted = Arc::new(StubWorker::default());
    let url = start(&dir, &restarted);
    let status: JobStatus = reqwest::Client::new()
        .get(format!("{url}/cover/jobs/{id}"))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let JobStatus::Done { app_exe_commit, .. } = status else {
        panic!("{status:?}");
    };
    assert_eq!(app_exe_commit, format!("0x{}", "11".repeat(32)));
}

/// The seal is kept on the service until the caller says it has it.
#[actix_web::test]
async fn the_job_is_kept_until_it_is_released() {
    let dir = temp_dir("release");
    let worker = Arc::new(StubWorker::default());
    let url = start(&dir, &worker);
    let prover = client(&url, TOKEN, EXE);
    let id = job_id(&journal(21));
    async fn status(url: &str, id: &str) -> u16 {
        reqwest::Client::new()
            .get(format!("{url}/cover/jobs/{id}"))
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    }

    prover.prove(vec![1; 8], journal(21)).await.unwrap();
    assert_eq!(status(&url, &id).await, 200);
    // Asked for again, with no new upload (a server that crashed before storing the seal).
    assert!(prover.prove(vec![1; 8], journal(21)).await.is_ok());
    assert_eq!(worker.calls.load(Ordering::SeqCst), 1);

    prover.release(&journal(21)).await;
    assert_eq!(status(&url, &id).await, 404);
}

#[test]
fn the_token_travels_only_over_https_or_loopback() {
    assert!(is_safe_url("https://prover.example.com:8443"));
    assert!(is_safe_url("http://127.0.0.1:13152"));
    assert!(is_safe_url("http://localhost:13152"));
    assert!(is_safe_url("http://[::1]:13152"));
    assert!(!is_safe_url("http://prover.example.com"));
    assert!(!is_safe_url("http://10.0.0.5:13152"));
    assert!(!is_safe_url("ftp://127.0.0.1"));
    assert!(!is_safe_url("not a url"));
}
