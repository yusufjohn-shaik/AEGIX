use crate::options::ProcessOptions;
use crate::output::{ProcessOutput, RawProcessOutput};
use aegix_core::error::{AegixError, ProcessError};
#[cfg(unix)]
use nix::sys::signal::{killpg, Signal};
#[cfg(unix)]
use nix::unistd::Pid;
#[cfg(windows)]
use process_wrap::tokio::{CommandWrap, JobObject, KillOnDrop};
use std::process::Stdio;
use std::time::Instant;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

/// Environment variables inherited from the parent process.
///
/// Everything else is dropped so engagement keys (`AEGIX_SCOPE_KEY`), cloud
/// credentials (`AWS_*`), and other ambient secrets cannot leak into
/// third-party scanners such as nuclei or schemathesis.
#[cfg(not(windows))]
const SAFE_INHERITED_ENV: [&str; 3] = ["PATH", "HOME", "LANG"];

/// Minimal Windows environment needed to resolve executables and temporary
/// files. Credential-bearing locations such as `APPDATA` are not inherited.
#[cfg(windows)]
const SAFE_INHERITED_ENV: [&str; 12] = [
    "PATH",
    "HOME",
    "LANG",
    "USERPROFILE",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "TEMP",
    "TMP",
    "PROGRAMFILES",
    "PROGRAMDATA",
];

/// Execute a subprocess under strict sandboxing, timeout, and buffer boundaries.
pub async fn execute_process(options: ProcessOptions) -> Result<ProcessOutput, AegixError> {
    let raw = execute_process_raw(options).await?;
    Ok(ProcessOutput {
        exit_code: raw.exit_code,
        stdout: String::from_utf8_lossy(&raw.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&raw.stderr).into_owned(),
        duration: raw.duration,
        truncated: raw.truncated,
    })
}

/// Execute a subprocess and return exact raw stdout/stderr bytes without UTF-8 inflation.
pub async fn execute_process_raw(options: ProcessOptions) -> Result<RawProcessOutput, AegixError> {
    let start_time = Instant::now();
    let mut cmd = Command::new(&options.command);

    cmd.args(&options.args);

    if let Some(ref cwd) = options.current_dir {
        cmd.current_dir(cwd);
    }

    // Start from an empty environment, then inherit only the non-secret
    // variables a normal CLI needs to resolve binaries and certificates.
    cmd.env_clear();
    for key in SAFE_INHERITED_ENV {
        if let Some(value) = std::env::var_os(key) {
            cmd.env(key, value);
        }
    }

    // Explicit per-call overrides are trusted caller input.
    for (k, v) in &options.envs {
        cmd.env(k, v);
    }
    for (k, v) in &options.os_envs {
        cmd.env(k, v);
    }

    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    // Reap the child even if the caller drops the future early.
    cmd.kill_on_drop(true);

    // Unix process-group isolation: ensures child and any spawned descendants
    // belong to a separate process group and cannot survive parent timeout.
    // `process_group` is a safe std API; no `pre_exec` unsafe block is needed.
    #[cfg(unix)]
    cmd.process_group(0);

    // Windows process-tree isolation: `JobObject` spawns the child suspended,
    // assigns it to a job object, then resumes it, so no descendant can be
    // created outside the job. `KillOnDrop` turns on kill-on-job-close, so
    // dropping the child (including on timeout/cancellation) terminates every
    // process in the job.
    #[cfg(windows)]
    let mut child = {
        let mut wrapped = CommandWrap::from(cmd);
        wrapped.wrap(JobObject).wrap(KillOnDrop);
        wrapped.spawn().map_err(|e| {
            AegixError::Process(ProcessError::ExecutionFailed {
                command: options.command.clone(),
                source: e,
            })
        })?
    };

    #[cfg(not(windows))]
    let mut child = cmd.spawn().map_err(|e| {
        AegixError::Process(ProcessError::ExecutionFailed {
            command: options.command.clone(),
            source: e,
        })
    })?;

    // A pid must fit in a positive i32 before it can be used with killpg.
    #[cfg(unix)]
    let child_pid = child
        .id()
        .and_then(|id| i32::try_from(id).ok())
        .filter(|id| *id > 0)
        .map(Pid::from_raw);

    #[cfg(windows)]
    let mut stdout_pipe = child.stdout().take();
    #[cfg(windows)]
    let mut stderr_pipe = child.stderr().take();
    #[cfg(not(windows))]
    let mut stdout_pipe = child.stdout.take();
    #[cfg(not(windows))]
    let mut stderr_pipe = child.stderr.take();

    let max_bytes = options.max_output_bytes;
    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let mut truncated = false;

    let read_future = async {
        let mut out_chunk = [0u8; 4096];
        let mut err_chunk = [0u8; 4096];

        loop {
            tokio::select! {
                res = async {
                    if let Some(ref mut pipe) = stdout_pipe {
                        pipe.read(&mut out_chunk).await
                    } else {
                        Ok(0)
                    }
                }, if stdout_pipe.is_some() => {
                    match res {
                        Ok(0) => stdout_pipe = None,
                        Ok(n) => {
                            let used = stdout_buf.len().saturating_add(stderr_buf.len());
                            if used < max_bytes {
                                let allowed = (max_bytes - used).min(n);
                                stdout_buf.extend_from_slice(&out_chunk[..allowed]);
                                if allowed < n {
                                    truncated = true;
                                }
                            } else {
                                truncated = true;
                            }
                        }
                        Err(_) => stdout_pipe = None,
                    }
                }
                res = async {
                    if let Some(ref mut pipe) = stderr_pipe {
                        pipe.read(&mut err_chunk).await
                    } else {
                        Ok(0)
                    }
                }, if stderr_pipe.is_some() => {
                    match res {
                        Ok(0) => stderr_pipe = None,
                        Ok(n) => {
                            let used = stdout_buf.len().saturating_add(stderr_buf.len());
                            if used < max_bytes {
                                let allowed = (max_bytes - used).min(n);
                                stderr_buf.extend_from_slice(&err_chunk[..allowed]);
                                if allowed < n {
                                    truncated = true;
                                }
                            } else {
                                truncated = true;
                            }
                        }
                        Err(_) => stderr_pipe = None,
                    }
                }
            }

            if stdout_pipe.is_none() && stderr_pipe.is_none() {
                break;
            }
        }

        child.wait().await
    };

    match tokio::time::timeout(options.timeout_duration, read_future).await {
        Ok(wait_result) => {
            let status = wait_result.map_err(|e| {
                AegixError::Process(ProcessError::ExecutionFailed {
                    command: options.command.clone(),
                    source: e,
                })
            })?;

            Ok(RawProcessOutput {
                exit_code: status.code(),
                stdout: stdout_buf,
                stderr: stderr_buf,
                duration: start_time.elapsed(),
                truncated,
            })
        }
        Err(_) => {
            // Timeout expired. Because `child` has not been reaped yet, POSIX
            // guarantees its PID/PGID has not been recycled — so signaling the
            // process group is safe even if the group leader already exited
            // and left grandchildren holding stdout/stderr open.
            #[cfg(unix)]
            if let Some(pid) = child_pid {
                let _ = killpg(pid, Signal::SIGTERM);
                tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
                let _ = killpg(pid, Signal::SIGKILL);
            }

            // On Windows this terminates the job object, reaping descendants.
            // Elsewhere it kills the direct child (process-group descendants
            // were already signalled above).
            let _ = child.start_kill();
            let _ = child.wait().await;

            let duration_secs = options
                .timeout_duration
                .as_secs()
                .max(u64::from(options.timeout_duration.subsec_nanos() > 0));
            Err(AegixError::Process(ProcessError::Timeout {
                command: options.command,
                duration_secs,
            }))
        }
    }
}
