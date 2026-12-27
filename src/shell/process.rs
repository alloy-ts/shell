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

/// Environment variables forwarded to a spawned host process. The worker
/// already minimizes its env, but the native runner may be called with an
/// inherited gateway environment (which holds GATEWAY_TOKEN / APPROVER_TOKEN),
/// so child processes never receive secrets implicitly.
const ENV_ALLOWLIST: &[&str] = &[
    "PATH", "HOME", "TZ", "LANG", "LC_ALL", "TMPDIR", "TERM", "USER", "LOGNAME",
];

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

/// Terminate the whole child process group by pgid, not just the direct
/// child, so a shell wrapper like `/bin/sh -c "sleep 1000"` cannot leave
/// orphan workers. Works even after `Child` has been moved into a waiter
/// thread (used by the bounded `wait()` path).
fn kill_child_group(pgid: u32) {
    // killpg(0, ...) signals *our own* process group, and a pgid above
    // i32::MAX would wrap negative as i32 (killpg(-1, ...) broadcasts to
    // every process we may signal). Neither is a child we spawned:
    // run_command sets process_group(0), so a real child pgid is its
    // positive pid. Refuse anything else.
    if pgid == 0 || pgid > i32::MAX as u32 {
        return;
    }
    #[cfg(unix)]
    {
        unsafe extern "C" {
            fn killpg(pgid: i32, sig: i32) -> i32;
        }
        unsafe {
            killpg(pgid as i32, 9);
        }
    }
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("taskkill")
            .args(["/PID", &pgid.to_string(), "/T", "/F"])
            .status();
    }
}

/// Terminate the whole child process group, not just the direct child, so a
/// shell wrapper like `/bin/sh -c "sleep 1000"` cannot leave orphan workers.
fn kill_child_tree(child: &mut std::process::Child) {
    kill_child_group(child.id());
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
    cmd.env_clear();
    let env_pairs: Vec<(String, String)> = match &options.env {
        Some(entries) => entries
            .iter()
            .map(|e| (e.name.clone(), e.value.clone()))
            .collect(),
        None => ENV_ALLOWLIST
            .iter()
            .filter_map(|k| std::env::var(k).ok().map(|v| ((*k).to_string(), v)))
            .collect(),
    };
    for (name, value) in env_pairs {
        if ENV_ALLOWLIST.contains(&name.as_str()) {
            cmd.env(name, value);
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

    let timeout_ms = options
        .timeout_ms
        .filter(|v| v.is_finite() && *v > 0.0)
        .unwrap_or(DEFAULT_TIMEOUT_MS as f64) as u64;
    let timeout = Duration::from_millis(timeout_ms.max(1));
    let deadline = Instant::now() + timeout;
    let cap = crate::shell::builtins::MAX_BUILTIN_BYTES;

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn {}: {}", options.program, e))?;

    if let (Some(input), Some(stdin)) = (options.input.clone(), child.stdin.take()) {
        let program = options.program.clone();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut stdin = stdin;
            let res = stdin
                .write_all(&input)
                .and_then(|_| stdin.flush())
                .map_err(|e| format!("failed to write stdin for {program}: {e}"));
            let _ = tx.send(res);
        });
        let remaining = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(remaining) {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                kill_child_tree(&mut child);
                return Err(e);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                kill_child_tree(&mut child);
                return Err(format!("stdin timed out after {timeout_ms} ms"));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                kill_child_tree(&mut child);
                return Err("stdin writer disconnected".to_string());
            }
        }
    }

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

    // Both pipes reached EOF, but the child itself may still be alive (e.g.
    // it closed stdio and went to sleep). Bound wait() under the same
    // deadline too, and kill the whole process group on expiry.
    let pgid = child.id();
    let (wait_tx, wait_rx) = mpsc::channel();
    std::thread::spawn(move || {
        let status = child.wait();
        let _ = wait_tx.send(status);
    });
    let remaining = deadline.saturating_duration_since(Instant::now());
    let status = match wait_rx.recv_timeout(remaining) {
        Ok(Ok(status)) => status,
        Ok(Err(e)) => {
            kill_child_group(pgid);
            return Err(format!("failed to wait for {}: {}", options.program, e));
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {
            kill_child_group(pgid);
            return Err(format!("wait timed out after {timeout_ms} ms"));
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            kill_child_group(pgid);
            return Err(format!("wait for {} disconnected", options.program));
        }
    };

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
    fn kill_child_group_refuses_own_and_wrapping_pgids() {
        // 0 would signal our own process group; > i32::MAX wraps
        // negative (killpg(-1) broadcasts). Both must be no-ops —
        // surviving this test is the assertion.
        kill_child_group(0);
        kill_child_group(i32::MAX as u32 + 1);
        kill_child_group(u32::MAX);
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

    #[cfg(unix)]
    #[test]
    fn run_command_wait_is_bounded_after_stdio_eof() {
        let dir = std::env::temp_dir().join(format!("shell-wait-{}-{}", std::process::id(), std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pid_file = dir.join("pid");
        // Close stdout/stderr before waiting on the sleeping grandchild so
        // both drain_stream readers see EOF and wait() is the only blocker.
        let script = format!(
            "sleep 5 & echo $! > {}; exec >/dev/null 2>&1; wait",
            pid_file.display()
        );
        let res = run_command(opts(Some(vec!["-c".into(), script]), Some(100.0)));
        assert!(res.unwrap_err().contains("timed out"));
        let pid = std::fs::read_to_string(&pid_file).unwrap().trim().to_string();
        let alive = Command::new("kill")
            .args(["-0", &pid])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(!alive, "orphan process {pid} survived bounded wait");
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

    #[test]
    fn run_command_stdin_write_is_bounded() {
        let mut o = opts(Some(vec!["-c".into(), "sleep 5".into()]), Some(100.0));
        // Larger than any pipe buffer: a child that never reads stdin would
        // otherwise block write_all indefinitely past the wall-clock deadline.
        o.input = Some(vec![b'x'; 4 * 1024 * 1024]);
        let err = run_command(o).unwrap_err();
        assert!(err.contains("timed out"), "{err}");
    }

    #[test]
    fn run_command_filters_sensitive_env() {
        let mut o = opts(Some(vec!["-c".into(), "/usr/bin/env".into()]), None);
        o.env = Some(vec![
            EnvEntry { name: "GATEWAY_TOKEN".into(), value: "secret-canary".into() },
            EnvEntry { name: "APPROVER_TOKEN".into(), value: "secret-canary".into() },
            EnvEntry { name: "PATH".into(), value: "/usr/bin:/bin".into() },
        ]);
        let res = run_command(o).unwrap();
        let binding = res.output.unwrap();
        let out = String::from_utf8_lossy(&binding.stdout);
        assert!(!out.contains("secret-canary"), "child received gateway secret");
        assert!(out.contains("PATH=/usr/bin:/bin"), "{out}");

        // Inherited (env: None) path must also strip host secrets.
        unsafe { std::env::set_var("SHELL_SECRET_CANARY_TEST", "secret-canary") };
        let mut o = opts(Some(vec!["-c".into(), "/usr/bin/env".into()]), None);
        o.env = None;
        let res = run_command(o).unwrap();
        let binding = res.output.unwrap();
        let out = String::from_utf8_lossy(&binding.stdout);
        assert!(!out.contains("secret-canary"), "child inherited host secret");
    }
}
