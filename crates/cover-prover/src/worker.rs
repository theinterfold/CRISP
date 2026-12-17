// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! The OpenVM worker as a subprocess.

use crate::{protocol::Identity, Prover, JOURNAL_LEN};
use async_trait::async_trait;
use std::{path::PathBuf, time::Duration};
use tracing::warn;

/// `interfold-openvm-prover prove`, one process per proof so that a failed proof cannot take the
/// service down.
pub struct WorkerProver {
    pub bin: PathBuf,
    pub cuda_bin: Option<PathBuf>,
    pub config: PathBuf,
    pub timeout: Duration,
    /// One directory per proof, each with the worker's pid file, so that a restarted server finds
    /// what a stopped one left (`clean_stale_work`).
    pub work_dir: PathBuf,
}

struct WorkDir(PathBuf);

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const PID_FILE: &str = "worker.pid";

/// Kill the process group of a worker: the worker and anything it started. A system call, not a
/// `kill` binary, which a minimal image does not have.
fn kill_group(pid: u32) {
    let Ok(pid) = i32::try_from(pid) else {
        return;
    };
    if pid > 1 {
        // SAFETY: `kill` takes plain integers and has no memory effects.
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        }
    }
}

/// Stops the worker's process group when dropped, unless the worker finished: a proof that is
/// abandoned (timed out, or its job deleted) must not keep the prover busy.
struct GroupGuard {
    pid: u32,
    armed: bool,
}

impl Drop for GroupGuard {
    fn drop(&mut self) {
        if self.armed {
            kill_group(self.pid);
        }
    }
}

/// Whether `pid` is a process running `bin`: a pid from a file can have been reused. Linux reads
/// `/proc/<pid>/cmdline`, which every image has; other systems (a development machine) ask `ps`.
fn is_worker(pid: u32, bin: &str) -> bool {
    #[cfg(target_os = "linux")]
    {
        std::fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|cmdline| {
            String::from_utf8_lossy(&cmdline)
                .replace('\0', " ")
                .contains(bin)
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        std::process::Command::new("ps")
            .args(["-p", &pid.to_string(), "-o", "args="])
            .output()
            .is_ok_and(|output| String::from_utf8_lossy(&output.stdout).contains(bin))
    }
}

/// Stop the workers that a previous process of this server left running and remove their
/// directories. Without this a restart would start a second proof beside the first on the same GPU
/// (a killed server does not take its worker along), and the directories of a crash would stay.
pub fn clean_stale_work(work_dir: &std::path::Path) -> anyhow::Result<()> {
    std::fs::create_dir_all(work_dir)?;
    for entry in std::fs::read_dir(work_dir)? {
        let path = entry?.path();
        if let Ok(pidfile) = std::fs::read_to_string(path.join(PID_FILE)) {
            let mut lines = pidfile.lines();
            if let (Some(Ok(pid)), Some(bin)) = (
                lines.next().map(str::parse::<u32>),
                lines.next().filter(|bin| !bin.is_empty()),
            ) {
                if is_worker(pid, bin) {
                    warn!("Stopping the availability worker (pid {pid}) that a previous process left running");
                    kill_group(pid);
                }
            }
        }
        let _ = std::fs::remove_dir_all(&path);
    }
    Ok(())
}

impl WorkerProver {
    async fn binary(&self) -> &PathBuf {
        if let Some(cuda) = &self.cuda_bin {
            let working = tokio::process::Command::new(cuda)
                .arg("probe")
                .output()
                .await
                .is_ok_and(|output| output.status.success());
            if working {
                return cuda;
            }
            warn!(
                "The CUDA worker found no working GPU; proving the availability cover on the CPU"
            );
        }
        &self.bin
    }
}

#[async_trait]
impl Prover for WorkerProver {
    async fn prove(&self, input: Vec<u8>, journal: [u8; JOURNAL_LEN]) -> anyhow::Result<Vec<u8>> {
        static JOBS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = self.work_dir.join(format!(
            "job-{}-{}",
            std::process::id(),
            JOBS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        tokio::fs::create_dir_all(&dir).await?;
        let dir = WorkDir(dir);
        let (input_path, journal_path, seal_path) = (
            dir.0.join("input.bin"),
            dir.0.join("journal.bin"),
            dir.0.join("seal.bin"),
        );
        tokio::fs::write(&input_path, &input).await?;
        drop(input);
        tokio::fs::write(&journal_path, journal).await?;
        let bin = self.binary().await;
        let mut command = tokio::process::Command::new(bin);
        command
            .arg("prove")
            .arg(&self.config)
            .arg(&input_path)
            .arg(&journal_path)
            .arg(&seal_path)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            // Its own process group, so that the worker and its children can be stopped together.
            .process_group(0)
            .kill_on_drop(true);
        let child = command.spawn()?;
        let pid = child
            .id()
            .ok_or_else(|| anyhow::anyhow!("the worker exited at once"))?;
        tokio::fs::write(dir.0.join(PID_FILE), format!("{pid}\n{}", bin.display())).await?;
        let mut guard = GroupGuard { pid, armed: true };
        let output = match tokio::time::timeout(self.timeout, child.wait_with_output()).await {
            Ok(output) => output?,
            Err(_) => anyhow::bail!("the worker did not finish within {:?}", self.timeout),
        };
        // It has exited: its group id may belong to something else by now.
        guard.armed = false;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let tail: String = stderr
                .chars()
                .rev()
                .take(2_000)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            anyhow::bail!("the worker failed ({}): {tail}", output.status);
        }
        Ok(tokio::fs::read(&seal_path).await?)
    }
}

/// The execution commitments the worker configuration `config_path` is for
/// (`app_commit.app_exe_commit` and `app_commit.app_vm_commit`).
pub fn configured_identity(config_path: &std::path::Path) -> anyhow::Result<Identity> {
    let config: serde_json::Value =
        serde_json::from_slice(&std::fs::read(config_path).map_err(|error| {
            anyhow::anyhow!("the worker configuration cannot be read: {error}")
        })?)
        .map_err(|error| anyhow::anyhow!("the worker configuration is not JSON: {error}"))?;
    let field = |name: &str| {
        config["app_commit"][name]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| anyhow::anyhow!("the worker configuration has no app_commit.{name}"))
    };
    Ok(Identity {
        app_exe_commit: field("app_exe_commit")?,
        app_vm_commit: field("app_vm_commit")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A worker that a stopped server left running is stopped at the next start, and the
    /// directories of dead ones are removed; a pid that is not the worker is left alone.
    #[cfg(unix)]
    #[test]
    fn a_restart_stops_the_worker_a_previous_process_left() {
        use std::os::unix::process::CommandExt;
        let work = std::env::temp_dir().join(format!("crisp-cover-work-{}", std::process::id()));
        let (running, unrelated, dead) = (work.join("a"), work.join("b"), work.join("c"));
        for dir in [&running, &unrelated, &dead] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .process_group(0)
            .spawn()
            .unwrap();
        std::fs::write(running.join(PID_FILE), format!("{}\nsleep", child.id())).unwrap();
        // This process is alive but is not the recorded worker.
        std::fs::write(
            unrelated.join(PID_FILE),
            format!("{}\n/no/such/worker", std::process::id()),
        )
        .unwrap();
        std::fs::write(dead.join("input.bin"), b"x").unwrap();

        clean_stale_work(&work).unwrap();

        let status = child.wait().unwrap();
        assert!(!status.success(), "the worker was killed: {status}");
        assert_eq!(std::fs::read_dir(&work).unwrap().count(), 0);
        std::fs::remove_dir_all(work).unwrap();
    }
}
