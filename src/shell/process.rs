//! Synchronous subprocess runner shared by the shell VM and the napi Task.
//!
//! Every child spawn goes through `run_command`, which enforces a wall-clock
//! timeout and a byte cap on stdout/stderr so a hostile command cannot hang
//! or OOM the host process.

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const DEFAULT_TIMEOUT_MS: u64 = 30_000;

#[derive(Clone, Debug)]
pub struct EnvEntry {
    pub name: String,
    pub value: String,
}

#[derive(Debug)]
pub struct CommandOptions {
    pub program: String,
    pub args: Option<Vec<String>>,
    pub cwd: Option<String>,
    pub env: Option<Vec<EnvEntry>>,
    pub input: Option<Vec<u8>>,
    pub timeout_ms: Option<f64>,
    pub cleanup_timeout_ms: Option<f64>,
    pub limits: Option<()>,
}

#[derive(Debug)]
pub struct ProcessOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: i32,
}

#[derive(Debug)]
pub struct ProcessStatus {
    pub code: Option<i32>,
}

#[derive(Debug)]
pub struct ProcessFailure {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub status: Option<ProcessStatus>,
}

#[derive(Debug)]
pub struct CommandResult {
    pub output: Option<ProcessOutput>,
    pub failure: Option<ProcessFailure>,
}

/// Terminate the whole child process group, not just the direct child, so a
/// shell wrapper like `/bin/sh -c "sleep 1000"` cannot leave orphan workers.
fn kill_child_tree(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        unsafe extern "C" {
            fn killpg(pgid: i32, sig: i32) -> i32;
        }
        unsafe {
            killpg(child.id() as i32, 9);
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Read a child stream on a dedicated thread, stopping at `cap` bytes.
fn drain_stream<R: Read + Send + 'static>(
    mut reader: R,
    cap: usize,
) -> mpsc::Receiver<Result<Vec<u8>, String>> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => {
                    let _ = tx.send(Ok(out));
                    break;
                }
                Ok(n) => {
                    if out.len().saturating_add(n) > cap {
                        let _ = tx.send(Err(format!("output exceeds {} byte limit", cap)));
                        break;
                    }
                    out.extend_from_slice(&buf[..n]);
                }
                Err(e) => {
                    let _ = tx.send(Err(format!("failed to read child output: {e}")));
                    break;
                }
            }
        }
    });
    rx
}

/// Spawn a child, feed optional stdin, and capture stdout/stderr under a
/// timeout and byte cap.
///
/// Returns `Err(message)` for spawn/write/wait/timeout/cap I/O failures. A
/// non-zero exit status is a `failure` in the returned `CommandResult`, not an
/// error.
pub fn run_command(options: CommandOptions) -> std::result::Result<CommandResult, String> {
    let mut cmd = Command::new(&options.program);
    if let Some(args) = &options.args {
        cmd.args(args);
    }
    if let Some(cwd) = &options.cwd {
        cmd.current_dir(cwd);
    }
    if let Some(env) = &options.env {
        for entry in env {
            cmd.env(&entry.name, &entry.value);
        }
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    if options.input.is_some() {
        cmd.stdin(Stdio::piped());
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn {}: {}", options.program, e))?;

    if let (Some(input), Some(stdin)) = (options.input.as_ref(), child.stdin.take()) {
        let mut stdin = stdin;
        stdin
            .write_all(input)
            .map_err(|e| format!("failed to write stdin for {}: {}", options.program, e))?;
    }

    let timeout_ms = options
        .timeout_ms
        .filter(|v| v.is_finite() && *v > 0.0)
        .unwrap_or(DEFAULT_TIMEOUT_MS as f64) as u64;
    let timeout = Duration::from_millis(timeout_ms.max(1));
    let deadline = Instant::now() + timeout;
    let cap = crate::shell::builtins::MAX_BUILTIN_BYTES;

    let stdout_rx = drain_stream(child.stdout.take().expect("stdout piped"), cap);
    let stderr_rx = drain_stream(child.stderr.take().expect("stderr piped"), cap);

    let read_bounded = |rx: mpsc::Receiver<Result<Vec<u8>, String>>,
                        label: &str|
     -> Result<Vec<u8>, String> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(remaining) {
            Ok(Ok(bytes)) => Ok(bytes),
            Ok(Err(e)) => Err(e),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                Err(format!("{label} timed out after {timeout_ms} ms"))
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Err(format!("{label} reader disconnected"))
            }
        }
    };

    let stdout = match read_bounded(stdout_rx, "stdout") {
        Ok(bytes) => bytes,
        Err(e) => {
            kill_child_tree(&mut child);
            return Err(e);
        }
    };
    let stderr = match read_bounded(stderr_rx, "stderr") {
        Ok(bytes) => bytes,
        Err(e) => {
            kill_child_tree(&mut child);
            return Err(e);
        }
    };

    let status = child
        .wait()
        .map_err(|e| format!("failed to wait for {}: {}", options.program, e))?;

    let code = status.code();
    if status.success() {
        Ok(CommandResult {
            output: Some(ProcessOutput {
                stdout,
                stderr,
                exit_code: code.unwrap_or(0),
            }),
            failure: None,
        })
    } else {
        Ok(CommandResult {
            output: None,
            failure: Some(ProcessFailure {
                stdout,
                stderr,
                status: Some(ProcessStatus { code }),
            }),
        })
    }
}

/// Flatten a `CommandResult` into `(stdout, stderr, exit_code)` plain data.
pub fn outcome_from_command_result(result: CommandResult) -> (Vec<u8>, Vec<u8>, i32) {
    if let Some(out) = result.output {
        (out.stdout, out.stderr, out.exit_code)
    } else if let Some(fail) = result.failure {
        let code = fail.status.and_then(|s| s.code).unwrap_or(1);
        (fail.stdout, fail.stderr, code)
    } else {
        (Vec::new(), Vec::new(), 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(args: Option<Vec<String>>, timeout_ms: Option<f64>) -> CommandOptions {
        CommandOptions {
            program: "/bin/sh".to_string(),
            args,
            cwd: None,
            env: None,
            input: None,
            timeout_ms,
            cleanup_timeout_ms: None,
            limits: None,
        }
    }

    #[test]
    fn run_command_enforces_timeout() {
        let res = run_command(opts(
            Some(vec!["-c".into(), "sleep 5".into()]),
            Some(100.0),
        ));
        let err = res.unwrap_err();
        assert!(err.contains("timed out"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn run_command_timeout_kills_process_group() {
        let dir = std::env::temp_dir().join(format!("shell-pg-{}-{}", std::process::id(), std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pid_file = dir.join("pid");
        let script = format!("sleep 5 & echo $! > {}; wait", pid_file.display());
        let res = run_command(opts(Some(vec!["-c".into(), script]), Some(100.0)));
        assert!(res.unwrap_err().contains("timed out"));
        let pid = std::fs::read_to_string(&pid_file).unwrap().trim().to_string();
        let alive = Command::new("kill")
            .args(["-0", &pid])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(!alive, "orphan process {pid} survived timeout");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_command_enforces_output_cap() {
        let cap = crate::shell::builtins::MAX_BUILTIN_BYTES;
        let res = run_command(opts(
            Some(vec![
                "-c".into(),
                format!("head -c {} /dev/zero", cap + 4096),
            ]),
            None,
        ));
        let err = res.unwrap_err();
        assert!(err.contains("byte limit"), "{err}");
    }
}
