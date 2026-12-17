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
}

#[async_trait]
impl Prover for StubWorker {
    async fn prove(&self, input: Vec<u8>, journal: [u8; JOURNAL_LEN]) -> anyhow::Result<Vec<u8>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let gate = self.gate.lock().unwrap().clone();
        if let Some(gate) = gate {
            self.entered.notify_one();
            gate.notified().await;
        }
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
    let store = Arc::new(JobStore::open(dir, identity(), service::DEFAULT_RETENTION).unwrap());
    let (server, addr) = service::serve(
        Shared::new(store, TOKEN),
        Arc::clone(worker) as Arc<dyn Prover>,
        "127.0.0.1:0".parse().unwrap(),
        service::DEFAULT_MAX_REQUEST_BYTES,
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
    // The client has the seal, so the service forgot the job.
    let raw = reqwest::Client::new()
        .get(format!("{url}/cover/jobs/{}", job_id(&journal(1))))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(raw.status(), 404);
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
    std::fs::write(path.join("journal.bin"), journal(4)).unwrap();
    std::fs::write(path.join("input.bin"), [1; 8]).unwrap();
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
