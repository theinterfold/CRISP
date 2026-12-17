// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! The CRISP server's side of the service: submit the guest's input, poll for the seal.
//!
//! The job is named by the journal's digest, so every step is safe to repeat. A server that
//! restarts while a proof is running asks for the same job again and finds it proving (or done)
//! instead of starting another; a service that restarted has kept its jobs.

use crate::{
    protocol::{job_body, job_id, same_commit, Identity, JobStatus},
    Prover, JOURNAL_LEN,
};
use async_trait::async_trait;
use std::time::{Duration, Instant};
use tracing::warn;

/// Time a request that carries the input may take: the input of a large round is tens of megabytes.
const UPLOAD_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// The service refused the token. Retrying cannot help.
#[derive(Debug)]
pub struct TokenRefused;

impl std::fmt::Display for TokenRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the cover prover refused the token")
    }
}

impl std::error::Error for TokenRefused {}

pub struct RemoteProver {
    base: reqwest::Url,
    token: String,
    http: reqwest::Client,
    poll_interval: Duration,
    /// How long one proof may take, from the submission.
    timeout: Duration,
    /// The execution commitment of guest B that this release pins: a seal made for another is refused.
    exe_commit: String,
}

impl RemoteProver {
    pub fn new(
        url: &str,
        token: &str,
        exe_commit: &str,
        poll_interval: Duration,
        timeout: Duration,
    ) -> anyhow::Result<Self> {
        let base = reqwest::Url::parse(&format!("{}/", url.trim().trim_end_matches('/')))
            .map_err(|error| anyhow::anyhow!("the cover prover URL is invalid: {error}"))?;
        Ok(Self {
            base,
            token: token.to_owned(),
            http: reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(10))
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            poll_interval,
            timeout,
            exe_commit: exe_commit.to_owned(),
        })
    }

    fn url(&self, path: &str) -> reqwest::Url {
        self.base.join(path).expect("a relative path joins")
    }

    fn get(&self, path: &str) -> reqwest::RequestBuilder {
        self.http
            .get(self.url(path))
            .bearer_auth(&self.token)
            .timeout(REQUEST_TIMEOUT)
    }

    /// The execution commitments the service's worker is configured for.
    pub async fn identity(&self) -> anyhow::Result<Identity> {
        let response = self.get("cover/identity").send().await?;
        Self::ok(response).await?.json().await.map_err(Into::into)
    }

    async fn ok(response: reqwest::Response) -> anyhow::Result<reqwest::Response> {
        let status = response.status();
        if status.is_success() {
            return Ok(response);
        }
        if status == reqwest::StatusCode::UNAUTHORIZED {
            return Err(TokenRefused.into());
        }
        anyhow::bail!("the cover prover answered {status}")
    }

    async fn status(&self, id: &str) -> anyhow::Result<Option<JobStatus>> {
        let response = self.get(&format!("cover/jobs/{id}")).send().await?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        Ok(Some(Self::ok(response).await?.json().await?))
    }
}

#[async_trait]
impl Prover for RemoteProver {
    async fn prove(&self, input: Vec<u8>, journal: [u8; JOURNAL_LEN]) -> anyhow::Result<Vec<u8>> {
        let id = job_id(&journal);
        let started = Instant::now();
        // The job may exist already (this server restarted, or this is a retry): ask before
        // sending the input again.
        let mut status = self.status(&id).await?;
        if matches!(status, None | Some(JobStatus::Failed { .. })) {
            let response = self
                .http
                .put(self.url(&format!("cover/jobs/{id}")))
                .bearer_auth(&self.token)
                .header("content-type", "application/octet-stream")
                .timeout(UPLOAD_TIMEOUT)
                .body(job_body(&journal, &input))
                .send()
                .await?;
            status = Some(Self::ok(response).await?.json().await?);
        }
        drop(input);
        loop {
            match status {
                Some(JobStatus::Done {
                    seal,
                    app_exe_commit,
                }) => {
                    anyhow::ensure!(
                        same_commit(&app_exe_commit, &self.exe_commit),
                        "the cover prover proved for execution commitment {app_exe_commit}, but this release pins {}",
                        self.exe_commit
                    );
                    let seal = hex::decode(seal.trim_start_matches("0x"))
                        .map_err(|error| anyhow::anyhow!("the seal is not hex: {error}"))?;
                    return Ok(seal);
                }
                Some(JobStatus::Failed { error }) => {
                    anyhow::bail!("the cover prover failed: {error}")
                }
                // Queued or proving, or the job vanished (its service was wiped): the next
                // pass either sees it or sends it again.
                _ => {}
            }
            anyhow::ensure!(
                started.elapsed() < self.timeout,
                "the cover prover did not finish within {:?}",
                self.timeout
            );
            tokio::time::sleep(self.poll_interval).await;
            status = match self.status(&id).await {
                Ok(Some(status)) => Some(status),
                Ok(None) => {
                    anyhow::bail!("the cover prover lost the job; it is sent again by the retry")
                }
                // A network failure while polling does not end a proof that is running there.
                Err(error) if error.downcast_ref::<TokenRefused>().is_none() => {
                    warn!("Could not poll the cover prover: {error:#}");
                    Some(JobStatus::Proving)
                }
                Err(error) => return Err(error),
            };
        }
    }

    async fn release(&self, journal: &[u8; JOURNAL_LEN]) {
        let id = job_id(journal);
        if let Err(error) = self
            .http
            .delete(self.url(&format!("cover/jobs/{id}")))
            .bearer_auth(&self.token)
            .timeout(REQUEST_TIMEOUT)
            .send()
            .await
        {
            warn!("Could not delete the cover job {id}: {error}");
        }
    }
}

/// Whether `url` may carry the bearer token: HTTPS, or a loopback host.
pub fn is_safe_url(url: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(url) else {
        return false;
    };
    match url.scheme() {
        "https" => url.host_str().is_some(),
        "http" => url.host_str().is_some_and(|host| {
            host == "localhost"
                || host
                    .trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        }),
        _ => false,
    }
}
