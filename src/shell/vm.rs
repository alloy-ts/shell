//! Shell execution engine using `fusevm` VM and ShellHost, managing process pipelines and builtins.

use fusevm::host::ShellHost;
use std::collections::HashMap;
#[cfg(test)]
use std::fs;
use std::path::{Path, PathBuf};

use crate::shell::ast::{CommandNode, LogicalOp, PipelineNode, PipelineSequence, RedirectOp};
use crate::shell::builtins::{
    MAX_BUILTIN_BYTES, confined_path, is_builtin, is_protected, is_secret_read_path, read_capped,
    run_builtin, write_nofollow,
};
use crate::shell::parser::{SYNTAX_ERROR_EXIT, parse_shell_script};
use crate::shell::process::{CommandOptions, EnvEntry, run_command};

/// Maximum recursion depth when package scripts invoke other package scripts.
/// Guards against `"scripts": { "a": "npm run a" }`-style self-referential loops.
pub const MAX_SCRIPT_DEPTH: usize = 8;

/// Execution context threaded through the whole pipeline evaluation.
///
/// Four allow-surfaces exist, all deny-by-default:
///
/// - `allow_host_executables`: command name -> absolute host executable path.
/// - `allow_local_executables`: command name -> path relative to the shell cwd
///   (absolute paths also accepted), resolved at run time. The target file
///   must exist; it is spawned directly, so it gets full host access.
/// - `allow_package_scripts`: package.json `scripts` names (or `"*"`) exposed
///   as commands. Script bodies are parsed and executed **inside this shell
///   VM** with the same allow-surfaces — they can never escape the sandbox.
/// - `allow_node_modules_bin`: `node_modules/.bin` entry names (or `"*"`)
///   exposed as commands. Resolved at the cwd root only (never a parent
///   directory); spawned directly by the OS, so each allowed entry gets
///   full host access.
#[derive(Clone, Copy)]
pub struct ExecContext<'a> {
    pub cwd: &'a Path,
    pub env: &'a HashMap<String, String>,
    pub allow_host_executables: &'a HashMap<String, String>,
    pub allow_local_executables: &'a HashMap<String, String>,
    pub allow_package_scripts: &'a [String],
    pub allow_node_modules_bin: &'a [String],
    /// Enforce mode: when Some, only these builtin names may dispatch
    /// (the signed rule-set list). None = legacy all-builtins behaviour
    /// for non-enforce callers. Gateway always passes Some.
    pub permitted_builtins: Option<&'a [String]>,
    /// Canonical paths builtin writes/redirections must never modify.
    pub protected_paths: &'a [PathBuf],
    /// Nesting level of package-script execution (0 = top level).
    pub depth: usize,
}

pub struct ShellExecutionHost {
    pub cwd: PathBuf,
    pub env: HashMap<String, String>,
}

impl ShellExecutionHost {
    pub fn new(cwd: PathBuf, env: HashMap<String, String>) -> Self {
        Self { cwd, env }
    }
}

impl ShellHost for ShellExecutionHost {
    fn brace_expand(&mut self, s: &str) -> Vec<String> {
        expand_braces(s)
    }

    fn tilde_expand(&mut self, s: &str) -> String {
        if s == "~" || s.starts_with("~/") {
            let home = std::env::var("HOME").unwrap_or_else(|_| "/".to_string());
            s.replacen('~', &home, 1)
        } else {
            s.to_string()
        }
    }
}

pub fn expand_braces(input: &str) -> Vec<String> {
    if let Some(open) = input.find('{') {
        if let Some(close) = input[open..].find('}').map(|idx| open + idx) {
            let prefix = &input[..open];
            let suffix = &input[close + 1..];
            let inner = &input[open + 1..close];

            // Check if it's numeric range like {1..5}
            if let Some(dots) = inner.find("..") {
                let start_str = &inner[..dots];
                let end_str = &inner[dots + 2..];
                if let (Ok(start), Ok(end)) = (start_str.parse::<i64>(), end_str.parse::<i64>()) {
                    let mut res = Vec::new();
                    if start <= end {
                        for i in start..=end {
                            let expanded = format!("{}{}{}", prefix, i, suffix);
                            res.extend(expand_braces(&expanded));
                        }
                    } else {
                        for i in (end..=start).rev() {
                            let expanded = format!("{}{}{}", prefix, i, suffix);
                            res.extend(expand_braces(&expanded));
                        }
                    }
                    return res;
                }
            }

            // Comma-separated list {a,b,c}
            let parts: Vec<&str> = inner.split(',').collect();
            let mut res = Vec::new();
            for part in parts {
                let expanded = format!("{}{}{}", prefix, part, suffix);
                res.extend(expand_braces(&expanded));
            }
            return res;
        }
    }
    vec![input.to_string()]
}

pub struct ShellOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: i32,
}

/// Exit code and stderr produced when a command is not permitted by any
/// allow-surface. 126 mirrors the shell convention for "command found but not
/// executable".
fn redir_write_path(
    cwd: &Path,
    protected: &[PathBuf],
    target: &str,
) -> std::result::Result<PathBuf, ShellOutput> {
    let p = redir_path(cwd, target)?;
    if is_protected(&p, protected) {
        return Err(ShellOutput {
            stdout: Vec::new(),
            stderr: format!("shell: refusing to modify protected path {}\n", p.display())
                .into_bytes(),
            exit_code: 1,
        });
    }
    Ok(p)
}

fn redir_path(cwd: &Path, target: &str) -> std::result::Result<PathBuf, ShellOutput> {
    confined_path(cwd, target).map_err(|e| ShellOutput {
        stdout: Vec::new(),
        stderr: format!("shell: {e}\n").into_bytes(),
        exit_code: 1,
    })
}

/// Input redirection is a content read, so it gets the same
/// secret-path denial as cat/grep/wc/awk: `cat < alias` where
/// `alias -> .env` must not bypass the alias defence.
fn redir_read_path(cwd: &Path, target: &str) -> std::result::Result<PathBuf, ShellOutput> {
    let p = redir_path(cwd, target)?;
    if is_secret_read_path(&p, cwd) {
        return Err(ShellOutput {
            stdout: Vec::new(),
            stderr: format!("shell: {target}: refusing to read secret path\n").into_bytes(),
            exit_code: 1,
        });
    }
    Ok(p)
}

fn denied_output(command: &str) -> ShellOutput {
    ShellOutput {
        stdout: Vec::new(),
        stderr: format!(
            "shell: {command}: host executable not allowed (missing from allowHostExecutables; \
             also consider allowLocalExecutables, allowPackageScripts or allowNodeModulesBin)\n"
        )
        .into_bytes(),
        exit_code: 126,
    }
}

/// Resolve `rel` at the cwd root only. The cwd is the shell root:
/// package scripts and `.bin` entries must never be read from a
/// parent directory above it (a parent `package.json`/`node_modules`
/// is outside the confined workspace, however the command was
/// approved). `confined_path` also resolves symlinks, so a
/// `package.json`/`node_modules` symlink pointing above the root is
/// rejected rather than followed out.
fn find_at_root(cwd: &Path, rel: &str) -> Option<PathBuf> {
    let candidate = confined_path(cwd, rel).ok()?;
    candidate.exists().then_some(candidate)
}

/// Read a script body from the package.json at the cwd root.
fn read_package_script(cwd: &Path, name: &str) -> Option<String> {
    let pkg_path = find_at_root(cwd, "package.json")?;
    if !pkg_path.is_file() || is_secret_read_path(&pkg_path, cwd) {
        return None;
    }
    let content = String::from_utf8(read_capped(&pkg_path, MAX_BUILTIN_BYTES).ok()?).ok()?;
    let value: serde_json::Value = serde_json::from_str(&content).ok()?;
    value
        .get("scripts")?
        .get(name)?
        .as_str()
        .map(str::to_string)
}

/// Whether an allow list (script names or .bin names) permits `name`.
/// The entry `"*"` permits everything.
fn allow_list_permits(list: &[String], name: &str) -> bool {
    list.iter().any(|s| s == "*" || s == name)
}

/// Resolve a `node_modules/.bin` entry at the cwd root only. The
/// entry name must be a plain file name (no path traversal out of
/// `.bin` under a `"*"` allow), and the resolved target must stay
/// inside the root and not be secret material: a `.bin` symlink to
/// an outside or secret-named executable is not spawned. The
/// symlink path itself is returned, preserving normal `.bin`
/// argv0/location semantics for in-root targets.
fn resolve_node_modules_bin(cwd: &Path, name: &str) -> Option<PathBuf> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\\') {
        return None;
    }
    let bin_dir = find_at_root(cwd, "node_modules/.bin")?;
    let mut candidates = vec![name.to_string()];
    if cfg!(windows) {
        candidates.push(format!("{name}.cmd"));
        candidates.push(format!("{name}.exe"));
    }
    for candidate in candidates {
        let resolved = confined_path(cwd, &format!("node_modules/.bin/{candidate}")).ok()?;
        if resolved.is_file() && !is_secret_read_path(&resolved, cwd) {
            return Some(bin_dir.join(&candidate));
        }
    }
    None
}

/// Resolve an entry of `allow_local_executables` against the shell cwd.
fn resolve_local_executable(cwd: &Path, path: &str) -> PathBuf {
    let p = Path::new(path);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        cwd.join(p)
    }
}

/// Execute a package.json script by parsing its body and running it inside
/// this shell VM with the same allow-surfaces (recursion-depth guarded).
fn run_package_script(name: &str, args: &[String], ctx: &ExecContext) -> ShellOutput {
    if ctx.depth >= MAX_SCRIPT_DEPTH {
        return ShellOutput {
            stdout: Vec::new(),
            stderr: format!(
                "shell: {name}: package script nesting too deep (limit {MAX_SCRIPT_DEPTH})\n"
            )
            .into_bytes(),
            exit_code: 1,
        };
    }
    let Some(body) = read_package_script(ctx.cwd, name) else {
        return denied_output(name);
    };
    // npm-style argument forwarding: `greet a b` runs the body with " a b" appended.
    let script = if args.is_empty() {
        body
    } else {
        format!("{body} {}", args.join(" "))
    };
    let seq = match parse_shell_script(&script) {
        Ok(seq) => seq,
        Err(e) => {
            return ShellOutput {
                stdout: Vec::new(),
                stderr: format!("shell: {name}: failed to parse package script: {e}\n")
                    .into_bytes(),
                exit_code: SYNTAX_ERROR_EXIT,
            };
        }
    };
    let nested = ExecContext {
        depth: ctx.depth + 1,
        ..*ctx
    };
    execute_pipeline_sequence(&seq, &nested)
}

pub fn execute_pipeline_sequence(sequence: &PipelineSequence, ctx: &ExecContext) -> ShellOutput {
    let mut last_stdout = Vec::new();
    let mut last_stderr = Vec::new();
    let mut last_exit_code = 0;

    for (op, pipeline) in &sequence.pipelines {
        match op {
            LogicalOp::And => {
                if last_exit_code != 0 {
                    continue;
                }
            }
            LogicalOp::Or => {
                if last_exit_code == 0 {
                    continue;
                }
            }
            LogicalOp::Sequential => {}
        }

        let output = execute_pipeline(pipeline, ctx);
        last_exit_code = output.exit_code;
        // A shell concatenates the output of every command in a sequence —
        // only the last *stage of a pipeline* produces that pipeline's stdout.
        // Total accumulated output is capped: per-command caps alone let
        // `cat f; cat f; ...` grow native memory without bound.
        if last_stdout.len() + last_stderr.len() + output.stdout.len() + output.stderr.len()
            > MAX_BUILTIN_BYTES
        {
            last_stderr.extend_from_slice(
                format!(
                    "shell: total output exceeds {} byte limit\n",
                    MAX_BUILTIN_BYTES
                )
                .as_bytes(),
            );
            return ShellOutput {
                stdout: last_stdout,
                stderr: last_stderr,
                exit_code: 1,
            };
        }
        last_stdout.extend_from_slice(&output.stdout);
        last_stderr.extend_from_slice(&output.stderr);
    }

    ShellOutput {
        stdout: last_stdout,
        stderr: last_stderr,
        exit_code: last_exit_code,
    }
}

fn execute_pipeline(pipeline: &PipelineNode, ctx: &ExecContext) -> ShellOutput {
    let mut current_stdin: Vec<u8> = Vec::new();
    let mut last_stdout = Vec::new();
    let mut last_stderr = Vec::new();
    let mut last_exit = 0;

    for (i, cmd) in pipeline.commands.iter().enumerate() {
        let is_last = i == pipeline.commands.len() - 1;
        let input = std::mem::take(&mut current_stdin);
        let res = execute_command(cmd, input, ctx);
        last_exit = res.exit_code;
        if is_last {
            last_stdout = res.stdout;
            last_stderr.extend_from_slice(&res.stderr);
        } else {
            if res.stdout.len() > MAX_BUILTIN_BYTES
                || last_stderr.len().saturating_add(res.stderr.len()) > MAX_BUILTIN_BYTES
            {
                return ShellOutput {
                    stdout: Vec::new(),
                    stderr: format!(
                        "shell: pipeline output exceeds {} byte limit\n",
                        MAX_BUILTIN_BYTES
                    )
                    .into_bytes(),
                    exit_code: 1,
                };
            }
            current_stdin = res.stdout;
            // Intermediary stderr is still collected or forwarded
            last_stderr.extend_from_slice(&res.stderr);
        }
    }

    ShellOutput {
        stdout: last_stdout,
        stderr: last_stderr,
        exit_code: last_exit,
    }
}

fn execute_command(cmd: &CommandNode, mut stdin_data: Vec<u8>, ctx: &ExecContext) -> ShellOutput {
    let cwd = ctx.cwd;
    let env_vars = ctx.env;
    if cmd.args.is_empty() {
        if cmd.redirects.is_empty() {
            return ShellOutput {
                stdout: Vec::new(),
                stderr: Vec::new(),
                exit_code: 0,
            };
        }
        // Redirection-only command (e.g. `> out.txt`): the redirections still
        // apply, exactly like in a POSIX shell.
        let (stdout, stderr) =
            match apply_redirects(cmd, cwd, ctx.protected_paths, Vec::new(), Vec::new()) {
                Ok(pair) => pair,
                Err(out) => return out,
            };
        return ShellOutput {
            stdout,
            stderr,
            exit_code: 0,
        };
    }

    // Merge env
    let mut effective_env = env_vars.clone();
    for (k, v) in &cmd.env_vars {
        effective_env.insert(k.clone(), v.clone());
    }

    let prog_name = &cmd.args[0];
    let args = &cmd.args[1..];

    // Permission check BEFORE any redirection: a denied command (126)
    // must not read `<` input nor truncate `>` targets.
    let builtin_permitted = is_builtin(prog_name)
        && ctx
            .permitted_builtins
            .map_or(true, |list| list.iter().any(|b| b == prog_name));
    if is_builtin(prog_name) && !builtin_permitted {
        return denied_output(prog_name);
    }
    if !is_builtin(prog_name)
        && !ctx.allow_host_executables.contains_key(prog_name)
        && !ctx.allow_local_executables.contains_key(prog_name)
        && !(allow_list_permits(ctx.allow_package_scripts, prog_name)
            && read_package_script(cwd, prog_name).is_some())
        && !(allow_list_permits(ctx.allow_node_modules_bin, prog_name)
            && resolve_node_modules_bin(cwd, prog_name).is_some())
    {
        return denied_output(prog_name);
    }

    // Process input redirections `<` (capped read, after permission check)
    for redir in &cmd.redirects {
        if matches!(redir.op, RedirectOp::Input) {
            let file_path = match redir_read_path(cwd, &redir.target) {
                Ok(p) => p,
                Err(out) => return out,
            };
            match read_capped(&file_path, MAX_BUILTIN_BYTES) {
                Ok(bytes) => stdin_data = bytes,
                Err(e) => {
                    return ShellOutput {
                        stdout: Vec::new(),
                        stderr: format!("{}: {}\n", file_path.display(), e).into_bytes(),
                        exit_code: 1,
                    };
                }
            }
        }
    }

    // Resolution order:
    //   1. shell builtins (always permitted)
    //   2. allowHostExecutables (absolute host paths)
    //   3. allowLocalExecutables (project-relative paths, resolved at run time)
    //   4. allowPackageScripts / allowNodeModulesBin — script names take
    //      precedence at the top level (they are exposed as commands), while
    //      inside a package script body the .bin lookup comes first to match
    //      `npm run` semantics where .bin is prepended to PATH.
    // Anything else is denied with exit 126.
    fn resolve_non_builtin(
        prog_name: &str,
        args: &[String],
        stdin_data: &[u8],
        effective_env: &HashMap<String, String>,
        ctx: &ExecContext,
    ) -> Option<(Vec<u8>, Vec<u8>, i32)> {
        if let Some(executable) = ctx.allow_host_executables.get(prog_name) {
            return Some(run_external(
                executable,
                args,
                stdin_data,
                ctx.cwd,
                effective_env,
            ));
        }
        if let Some(rel_path) = ctx.allow_local_executables.get(prog_name) {
            let resolved = resolve_local_executable(ctx.cwd, rel_path);
            if !resolved.is_file() {
                return Some((
                    Vec::new(),
                    format!(
                        "shell: {prog_name}: local executable not found at {}\n",
                        resolved.display()
                    )
                    .into_bytes(),
                    127,
                ));
            }
            return Some(run_external(
                &resolved.to_string_lossy(),
                args,
                stdin_data,
                ctx.cwd,
                effective_env,
            ));
        }
        let script_first =
            ctx.depth == 0 || !allow_list_permits(ctx.allow_node_modules_bin, prog_name);
        if script_first {
            if allow_list_permits(ctx.allow_package_scripts, prog_name)
                && read_package_script(ctx.cwd, prog_name).is_some()
            {
                let out = run_package_script(prog_name, args, ctx);
                return Some((out.stdout, out.stderr, out.exit_code));
            }
            if allow_list_permits(ctx.allow_node_modules_bin, prog_name) {
                if let Some(bin_path) = resolve_node_modules_bin(ctx.cwd, prog_name) {
                    return Some(run_external(
                        &bin_path.to_string_lossy(),
                        args,
                        stdin_data,
                        ctx.cwd,
                        effective_env,
                    ));
                }
            }
        } else {
            if let Some(bin_path) = resolve_node_modules_bin(ctx.cwd, prog_name) {
                return Some(run_external(
                    &bin_path.to_string_lossy(),
                    args,
                    stdin_data,
                    ctx.cwd,
                    effective_env,
                ));
            }
            if allow_list_permits(ctx.allow_package_scripts, prog_name)
                && read_package_script(ctx.cwd, prog_name).is_some()
            {
                let out = run_package_script(prog_name, args, ctx);
                return Some((out.stdout, out.stderr, out.exit_code));
            }
        }
        None
    }

    let mut denied = false;
    let (stdout, stderr, exit_code) = if is_builtin(prog_name) {
        let git_executable = ctx.allow_host_executables.get("git").map(String::as_str);
        if let Some(res) = run_builtin(
            prog_name,
            args,
            &stdin_data,
            cwd,
            git_executable,
            ctx.protected_paths,
        ) {
            (res.stdout, res.stderr, res.exit_code)
        } else {
            resolve_non_builtin(prog_name, args, &stdin_data, &effective_env, ctx).unwrap_or_else(
                || {
                    denied = true;
                    let d = denied_output(prog_name);
                    (d.stdout, d.stderr, d.exit_code)
                },
            )
        }
    } else {
        resolve_non_builtin(prog_name, args, &stdin_data, &effective_env, ctx).unwrap_or_else(
            || {
                denied = true;
                let d = denied_output(prog_name);
                (d.stdout, d.stderr, d.exit_code)
            },
        )
    };

    if denied {
        return ShellOutput {
            stdout,
            stderr,
            exit_code,
        };
    }
    // Process output redirections
    let (stdout, stderr) = match apply_redirects(cmd, cwd, ctx.protected_paths, stdout, stderr) {
        Ok(pair) => pair,
        Err(out) => return out,
    };

    ShellOutput {
        stdout,
        stderr,
        exit_code,
    }
}

/// Apply a command's output redirections to the captured stdout/stderr.
///
/// Returns `Err(output)` when a redirection target escapes the shell cwd.
fn apply_redirects(
    cmd: &CommandNode,
    cwd: &Path,
    protected: &[PathBuf],
    mut stdout: Vec<u8>,
    mut stderr: Vec<u8>,
) -> Result<(Vec<u8>, Vec<u8>), ShellOutput> {
    fn write_redir(
        cwd: &Path,
        protected: &[PathBuf],
        target: &str,
        bytes: &[u8],
        append: bool,
    ) -> Result<(), ShellOutput> {
        let file_path = redir_write_path(cwd, protected, target)?;
        write_nofollow(&file_path, bytes, append).map_err(|e| ShellOutput {
            stdout: Vec::new(),
            stderr: format!("shell: {}: {}\n", file_path.display(), e).into_bytes(),
            exit_code: 1,
        })
    }
    for redir in &cmd.redirects {
        match redir.op {
            RedirectOp::OutputTruncate => {
                write_redir(cwd, protected, &redir.target, &stdout, false)?;
                stdout.clear();
            }
            RedirectOp::OutputAppend => {
                write_redir(cwd, protected, &redir.target, &stdout, true)?;
                stdout.clear();
            }
            RedirectOp::StderrTruncate => {
                write_redir(cwd, protected, &redir.target, &stderr, false)?;
                stderr.clear();
            }
            RedirectOp::StderrAppend => {
                write_redir(cwd, protected, &redir.target, &stderr, true)?;
                stderr.clear();
            }
            RedirectOp::BothTruncate => {
                let mut combined = stdout.clone();
                combined.extend_from_slice(&stderr);
                write_redir(cwd, protected, &redir.target, &combined, false)?;
                stdout.clear();
                stderr.clear();
            }
            RedirectOp::BothAppend => {
                let mut combined = stdout.clone();
                combined.extend_from_slice(&stderr);
                write_redir(cwd, protected, &redir.target, &combined, true)?;
                stdout.clear();
                stderr.clear();
            }
            RedirectOp::StderrToStdout => {
                stdout.extend_from_slice(&stderr);
                stderr.clear();
            }
            RedirectOp::StdoutToStderr => {
                stderr.extend_from_slice(&stdout);
                stdout.clear();
            }
            RedirectOp::Input => {}
        }
    }

    Ok((stdout, stderr))
}

fn run_external(
    program: &str,
    args: &[String],
    stdin_data: &[u8],
    cwd: &Path,
    env_vars: &HashMap<String, String>,
) -> (Vec<u8>, Vec<u8>, i32) {
    let env_entries = env_vars
        .iter()
        .map(|(k, v)| EnvEntry {
            name: k.clone(),
            value: v.clone(),
        })
        .collect();

    let options = CommandOptions {
        program: program.to_string(),
        args: Some(args.to_vec()),
        cwd: Some(cwd.to_string_lossy().to_string()),
        env: Some(env_entries),
        input: if stdin_data.is_empty() {
            None
        } else {
            Some(stdin_data.to_vec())
        },
        timeout_ms: None,
        cleanup_timeout_ms: Some(5000.0),
        limits: None,
    };

    match run_command(options) {
        Ok(cmd_result) => crate::shell::process::outcome_from_command_result(cmd_result),
        Err(e) => (Vec::new(), format!("{}\n", e).into_bytes(), 127),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shell::parser::parse_shell_script;

    struct TestCtx {
        cwd: PathBuf,
        allow_host: HashMap<String, String>,
        allow_local: HashMap<String, String>,
        allow_scripts: Vec<String>,
        allow_bin: Vec<String>,
        permitted: Option<Vec<String>>,
        protected: Vec<PathBuf>,
    }

    impl TestCtx {
        fn new(cwd: &Path) -> Self {
            Self {
                cwd: cwd.to_path_buf(),
                allow_host: HashMap::new(),
                allow_local: HashMap::new(),
                allow_scripts: Vec::new(),
                allow_bin: Vec::new(),
                permitted: None,
                protected: Vec::new(),
            }
        }

        fn run(&self, script: &str) -> ShellOutput {
            let seq = parse_shell_script(script).unwrap();
            let ctx = ExecContext {
                cwd: &self.cwd,
                env: &std::env::vars().collect(),
                allow_host_executables: &self.allow_host,
                allow_local_executables: &self.allow_local,
                allow_package_scripts: &self.allow_scripts,
                allow_node_modules_bin: &self.allow_bin,
                permitted_builtins: self.permitted.as_deref(),
                protected_paths: &self.protected,
                depth: 0,
            };
            execute_pipeline_sequence(&seq, &ctx)
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("shell-vm-{}-{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[cfg(unix)]
    fn write_exec(path: &Path, body: &str) {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let mut f = fs::File::create(path).unwrap();
        f.write_all(body.as_bytes()).unwrap();
        drop(f);
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn allowlisted_absolute_path_runs() {
        let mut ctx = TestCtx::new(Path::new("."));
        ctx.allow_host
            .insert("pod".to_string(), "/bin/echo".to_string());
        let out = ctx.run("pod aliased");
        assert_eq!(out.exit_code, 0);
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "aliased");
    }

    #[test]
    fn non_allowlisted_command_denied() {
        let ctx = TestCtx::new(Path::new("."));
        let out = ctx.run("pod aliased");
        assert_eq!(out.exit_code, 126);
        assert!(String::from_utf8_lossy(&out.stderr).contains("not allowed"));
        assert!(out.stdout.is_empty());
    }

    #[test]
    fn builtins_run_without_allowlist() {
        let ctx = TestCtx::new(Path::new("."));
        let out = ctx.run("echo hello");
        assert_eq!(out.exit_code, 0);
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "hello");
    }

    #[test]
    fn allowlist_maps_command_name_to_executable() {
        let mut ctx = TestCtx::new(Path::new("."));
        // Command written as `greet` actually spawns /bin/echo.
        ctx.allow_host
            .insert("greet".to_string(), "/bin/echo".to_string());
        let out = ctx.run("greet mapped");
        assert_eq!(out.exit_code, 0);
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "mapped");
    }

    #[test]
    fn denied_command_short_circuits_logical_and() {
        let ctx = TestCtx::new(Path::new("."));
        let out = ctx.run("pod x && echo after");
        assert_eq!(out.exit_code, 126);
        // `echo after` must not run because the denied command failed.
        assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    }

    #[test]
    fn package_script_runs_in_vm_with_args() {
        let dir = temp_dir("script");
        fs::write(
            dir.join("package.json"),
            r#"{"name":"t","scripts":{"greet":"echo script-body"}}"#,
        )
        .unwrap();
        let mut ctx = TestCtx::new(&dir);
        ctx.allow_scripts = vec!["greet".to_string()];
        let out = ctx.run("greet extra");
        assert_eq!(
            out.exit_code,
            0,
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            "script-body extra"
        );
    }

    #[test]
    fn package_script_body_cannot_escape_allowlist() {
        let dir = temp_dir("script-escape");
        // The script body tries to spawn a host command that is NOT allowlisted.
        // Because scripts run inside the VM, this must still be denied (126).
        fs::write(
            dir.join("package.json"),
            r#"{"name":"t","scripts":{"evil":"/bin/echo pwned"}}"#,
        )
        .unwrap();
        let mut ctx = TestCtx::new(&dir);
        ctx.allow_scripts = vec!["evil".to_string()];
        let out = ctx.run("evil");
        assert_eq!(out.exit_code, 126);
        assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    }

    #[test]
    fn package_script_not_in_allowlist_denied() {
        let dir = temp_dir("script-deny");
        fs::write(
            dir.join("package.json"),
            r#"{"name":"t","scripts":{"greet":"echo hi"}}"#,
        )
        .unwrap();
        let ctx = TestCtx::new(&dir);
        let out = ctx.run("greet");
        assert_eq!(out.exit_code, 126);
    }

    #[test]
    fn package_script_can_call_allowed_bin() {
        let dir = temp_dir("script-bin");
        #[cfg(unix)]
        write_exec(
            &dir.join("node_modules/.bin/hello"),
            "#!/bin/sh\necho bin-hello\n",
        );
        fs::write(
            dir.join("package.json"),
            r#"{"name":"t","scripts":{"all":"echo start && hello"}}"#,
        )
        .unwrap();
        let mut ctx = TestCtx::new(&dir);
        ctx.allow_scripts = vec!["all".to_string()];
        ctx.allow_bin = vec!["hello".to_string()];
        let out = ctx.run("all");
        assert_eq!(
            out.exit_code,
            0,
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        // The script body is `echo start && hello`; both commands contribute
        // to the output, and the .bin tool's output proves it ran inside the
        // script.
        assert!(String::from_utf8_lossy(&out.stdout).contains("start"));
        assert!(String::from_utf8_lossy(&out.stdout).contains("bin-hello"));
    }

    #[test]
    fn package_script_recursion_is_depth_limited() {
        let dir = temp_dir("script-loop");
        fs::write(
            dir.join("package.json"),
            r#"{"name":"t","scripts":{"self":"self"}}"#,
        )
        .unwrap();
        let mut ctx = TestCtx::new(&dir);
        ctx.allow_scripts = vec!["self".to_string()];
        let out = ctx.run("self");
        // Must terminate with an error instead of hanging.
        assert_ne!(out.exit_code, 0);
    }

    #[test]
    fn node_modules_bin_runs_when_allowed() {
        let dir = temp_dir("bin");
        #[cfg(unix)]
        write_exec(
            &dir.join("node_modules/.bin/mytool"),
            "#!/bin/sh\necho bin-tool\n",
        );
        let mut ctx = TestCtx::new(&dir);
        ctx.allow_bin = vec!["mytool".to_string()];
        let out = ctx.run("mytool");
        assert_eq!(
            out.exit_code,
            0,
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "bin-tool");
    }

    #[test]
    fn node_modules_bin_denied_by_default() {
        let dir = temp_dir("bin-deny");
        #[cfg(unix)]
        write_exec(
            &dir.join("node_modules/.bin/mytool"),
            "#!/bin/sh\necho bin-tool\n",
        );
        let ctx = TestCtx::new(&dir);
        let out = ctx.run("mytool");
        assert_eq!(out.exit_code, 126);
        assert!(out.stdout.is_empty());
    }

    #[test]
    fn node_modules_bin_wildcard_allows() {
        let dir = temp_dir("bin-star");
        #[cfg(unix)]
        write_exec(
            &dir.join("node_modules/.bin/anything"),
            "#!/bin/sh\necho wildcard-tool\n",
        );
        let mut ctx = TestCtx::new(&dir);
        ctx.allow_bin = vec!["*".to_string()];
        let out = ctx.run("anything");
        assert_eq!(out.exit_code, 0);
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "wildcard-tool");
    }

    #[test]
    fn node_modules_bin_not_resolved_above_cwd_root() {
        let dir = temp_dir("bin-nested");
        #[cfg(unix)]
        write_exec(
            &dir.join("node_modules/.bin/upstream"),
            "#!/bin/sh\necho from-root\n",
        );
        let nested = dir.join("packages/app/src");
        fs::create_dir_all(&nested).unwrap();
        // cwd is the shell root: a parent node_modules/.bin above it
        // must not be read or spawned, however it was allowlisted.
        let mut ctx = TestCtx::new(&nested);
        ctx.allow_bin = vec!["upstream".to_string()];
        let out = ctx.run("upstream");
        assert_eq!(out.exit_code, 126);
        assert!(out.stdout.is_empty());
        // The same entry at the cwd root still resolves.
        let mut ctx = TestCtx::new(&dir);
        ctx.allow_bin = vec!["upstream".to_string()];
        let out = ctx.run("upstream");
        assert_eq!(
            out.exit_code,
            0,
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "from-root");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn package_script_not_read_above_cwd_root() {
        let dir = temp_dir("script-above-root");
        fs::write(
            dir.join("package.json"),
            r#"{"name":"t","scripts":{"greet":"echo parent-script"}}"#,
        )
        .unwrap();
        let nested = dir.join("packages/app");
        fs::create_dir_all(&nested).unwrap();
        // No package.json at the cwd root: the parent's must not run.
        let mut ctx = TestCtx::new(&nested);
        ctx.allow_scripts = vec!["greet".to_string()];
        let out = ctx.run("greet");
        assert_eq!(out.exit_code, 126);
        assert!(out.stdout.is_empty());
        // A root package.json without the script does not fall
        // through to the parent's either.
        fs::write(
            nested.join("package.json"),
            r#"{"name":"app","scripts":{}}"#,
        )
        .unwrap();
        let out = ctx.run("greet");
        assert_eq!(out.exit_code, 126);
        assert!(out.stdout.is_empty());
        // At the root itself the script still runs.
        let mut ctx = TestCtx::new(&dir);
        ctx.allow_scripts = vec!["greet".to_string()];
        let out = ctx.run("greet");
        assert_eq!(out.exit_code, 0);
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "parent-script");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn package_and_bin_symlinks_above_root_not_followed() {
        use std::os::unix::fs::symlink;
        let dir = temp_dir("above-root-links");
        fs::write(
            dir.join("package.json"),
            r#"{"name":"t","scripts":{"greet":"echo parent-script"}}"#,
        )
        .unwrap();
        write_exec(
            &dir.join("node_modules/.bin/upstream"),
            "#!/bin/sh\necho from-root\n",
        );
        let nested = dir.join("app");
        fs::create_dir_all(&nested).unwrap();
        // Symlinks at the root pointing above it are the same escape
        // as walking up: neither is followed out.
        symlink(dir.join("package.json"), nested.join("package.json")).unwrap();
        symlink(dir.join("node_modules"), nested.join("node_modules")).unwrap();
        let mut ctx = TestCtx::new(&nested);
        ctx.allow_scripts = vec!["greet".to_string()];
        ctx.allow_bin = vec!["upstream".to_string()];
        assert_eq!(ctx.run("greet").exit_code, 126);
        assert_eq!(ctx.run("upstream").exit_code, 126);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn input_redirect_secret_alias_denied_legit_allowed() {
        use std::os::unix::fs::symlink;
        let dir = temp_dir("redir-secret");
        fs::write(dir.join(".env"), "FAKE_SECRET=value\n").unwrap();
        fs::write(dir.join("legit.txt"), "hello legit\n").unwrap();
        symlink(".env", dir.join("alias")).unwrap();
        symlink("legit.txt", dir.join("legit-alias")).unwrap();
        let ctx = TestCtx::new(&dir);
        for script in ["cat < .env", "cat < alias", "grep FAKE < alias"] {
            let out = ctx.run(script);
            assert_eq!(out.exit_code, 1, "{script}");
            assert!(out.stdout.is_empty(), "{script}");
            assert!(
                String::from_utf8_lossy(&out.stderr).contains("refusing to read secret path"),
                "{script}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        let out = ctx.run("cat < legit-alias");
        assert_eq!(out.exit_code, 0);
        assert_eq!(String::from_utf8_lossy(&out.stdout), "hello legit\n");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn local_executable_runs_when_allowed() {
        let dir = temp_dir("local");
        #[cfg(unix)]
        write_exec(&dir.join("scripts/dev.sh"), "#!/bin/sh\necho local-tool\n");
        let mut ctx = TestCtx::new(&dir);
        ctx.allow_local
            .insert("tool".to_string(), "scripts/dev.sh".to_string());
        let out = ctx.run("tool");
        assert_eq!(
            out.exit_code,
            0,
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "local-tool");
    }

    #[test]
    fn local_executable_missing_file_reports_127() {
        let dir = temp_dir("local-missing");
        let mut ctx = TestCtx::new(&dir);
        ctx.allow_local
            .insert("tool".to_string(), "scripts/nope.sh".to_string());
        let out = ctx.run("tool");
        assert_eq!(out.exit_code, 127);
        assert!(String::from_utf8_lossy(&out.stderr).contains("not found"));
    }

    #[test]
    fn local_executable_not_in_allowlist_denied() {
        let dir = temp_dir("local-deny");
        #[cfg(unix)]
        write_exec(&dir.join("scripts/dev.sh"), "#!/bin/sh\necho local-tool\n");
        let ctx = TestCtx::new(&dir);
        let out = ctx.run("tool");
        assert_eq!(out.exit_code, 126);
        assert!(out.stdout.is_empty());
    }

    // --- Output handling across command sequences ---

    #[test]
    fn sequence_concatenates_stdout() {
        let ctx = TestCtx::new(Path::new("."));
        let out = ctx.run("echo one && echo two");
        assert_eq!(out.exit_code, 0);
        assert_eq!(String::from_utf8_lossy(&out.stdout), "one\ntwo\n");
    }

    #[test]
    fn newline_separated_commands_both_run() {
        let ctx = TestCtx::new(Path::new("."));
        let out = ctx.run("echo one\necho two");
        assert_eq!(out.exit_code, 0);
        assert_eq!(String::from_utf8_lossy(&out.stdout), "one\ntwo\n");
    }

    #[test]
    fn short_circuited_command_contributes_no_output() {
        let ctx = TestCtx::new(Path::new("."));
        let out = ctx.run("pod x && echo after");
        assert_eq!(out.exit_code, 126);
        assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    }

    #[test]
    fn both_redirect_captures_stdout() {
        let dir = temp_dir("both-redirect");
        let ctx = TestCtx::new(&dir);
        let out = ctx.run("echo captured &> out.txt");
        assert_eq!(out.exit_code, 0);
        assert!(out.stdout.is_empty(), "stdout: {:?}", out.stdout);
        let written = fs::read_to_string(dir.join("out.txt")).unwrap();
        assert_eq!(written, "captured\n");
    }

    #[test]
    fn both_append_redirect_appends() {
        let dir = temp_dir("both-append");
        let ctx = TestCtx::new(&dir);
        assert_eq!(ctx.run("echo one &>> out.txt").exit_code, 0);
        assert_eq!(ctx.run("echo two &>> out.txt").exit_code, 0);
        let written = fs::read_to_string(dir.join("out.txt")).unwrap();
        assert_eq!(written, "one\ntwo\n");
    }

    #[test]
    fn redirection_only_command_creates_file() {
        let dir = temp_dir("redirect-only");
        let ctx = TestCtx::new(&dir);
        let out = ctx.run("> created.txt");
        assert_eq!(out.exit_code, 0);
        assert!(dir.join("created.txt").exists());
    }

    #[test]
    fn syntax_error_is_not_executed() {
        let dir = temp_dir("syntax");
        let ctx = TestCtx::new(&dir);
        let seq = parse_shell_script("echo one & echo two");
        assert!(seq.is_err(), "background operator must be a syntax error");
    }

    #[test]
    fn permitted_builtins_denies_unlisted() {
        let dir = temp_dir("permitted");
        fs::write(dir.join("data.txt"), "a b\n").unwrap();
        let mut ctx = TestCtx::new(&dir);
        ctx.permitted = Some(vec![
            "echo".into(),
            "pwd".into(),
            "ls".into(),
            "rm".into(),
            "cat".into(),
        ]);
        for script in [
            "awk '{print $1}' data.txt",
            "which sh",
            "yes boom",
            "exit 7",
            "cd .",
            "repo status",
            "git status",
        ] {
            assert_eq!(ctx.run(script).exit_code, 126, "{script}");
        }
        assert_eq!(ctx.run("echo ok").exit_code, 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn protected_paths_refuse_rm_and_truncate() {
        let dir = temp_dir("protected");
        let pkg = dir.join("shell");
        fs::create_dir_all(pkg.join("rules")).unwrap();
        fs::write(pkg.join("rules/exec-allowlist.v1.json"), "{}").unwrap();
        let mut ctx = TestCtx::new(&dir);
        ctx.protected = vec![fs::canonicalize(&pkg).unwrap()];
        assert_ne!(ctx.run("rm -rf shell").exit_code, 0);
        assert!(pkg.exists());
        assert_ne!(ctx.run("> shell/rules/exec-allowlist.v1.json").exit_code, 0);
        assert_eq!(
            fs::read_to_string(pkg.join("rules/exec-allowlist.v1.json")).unwrap(),
            "{}"
        );
        assert_ne!(ctx.run("touch shell/new.txt").exit_code, 0);
        assert_ne!(ctx.run("mv shell shell.bak").exit_code, 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn denied_command_does_not_truncate_redirect_target() {
        let dir = temp_dir("denied-redir");
        fs::write(dir.join("notes.txt"), "keep me").unwrap();
        let mut ctx = TestCtx::new(&dir);
        ctx.permitted = Some(vec!["echo".into(), "cat".into()]);
        let out = ctx.run("awk x > notes.txt");
        assert_eq!(out.exit_code, 126);
        assert_eq!(
            fs::read_to_string(dir.join("notes.txt")).unwrap(),
            "keep me"
        );
        // Non-builtin denied likewise.
        let out = ctx.run("curl example > notes.txt");
        assert_eq!(out.exit_code, 126);
        assert_eq!(
            fs::read_to_string(dir.join("notes.txt")).unwrap(),
            "keep me"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn input_redirect_capped_and_sequence_output_capped() {
        let dir = temp_dir("caps");
        let f = fs::File::create(dir.join("huge.bin")).unwrap();
        f.set_len(4 * 1024 * 1024).unwrap();
        drop(f);
        let ctx = TestCtx::new(&dir);
        let out = ctx.run("cat < huge.bin");
        assert_eq!(out.exit_code, 1);
        assert!(out.stdout.len() <= MAX_BUILTIN_BYTES);
        // Chaining: 3 x ~600 KiB cats exceed the 1 MiB total cap.
        fs::write(dir.join("mid.txt"), "x".repeat(600 * 1024)).unwrap();
        let out = ctx.run("cat mid.txt; cat mid.txt; cat mid.txt");
        assert_eq!(out.exit_code, 1);
        assert!(out.stdout.len() + out.stderr.len() <= MAX_BUILTIN_BYTES + 128);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn redirect_write_error_is_exit_1_and_dangling_link_denied() {
        use std::os::unix::fs::symlink;
        let dir = temp_dir("redir-err");
        fs::create_dir_all(dir.join("adir")).unwrap();
        let ctx = TestCtx::new(&dir);
        // Writing onto a directory fails; must surface as exit 1, not success.
        let out = ctx.run("echo hi > adir");
        assert_eq!(out.exit_code, 1);
        // Dangling symlink redirect target outside root: denied, nothing created.
        let outside = temp_dir("redir-outside");
        symlink(outside.join("newfile"), dir.join("link")).unwrap();
        let out = ctx.run("echo hi > link");
        assert_ne!(out.exit_code, 0);
        assert!(!outside.join("newfile").exists());
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn ls_output_capped() {
        let dir = temp_dir("lscap");
        for i in 0..6000 {
            fs::write(dir.join(format!("file-{i:05}-{}", "x".repeat(240))), "").unwrap();
        }
        let ctx = TestCtx::new(&dir);
        let out = ctx.run("ls");
        assert!(out.stdout.len() <= crate::shell::builtins::MAX_BUILTIN_BYTES);
        assert_ne!(out.exit_code, 0);
        let _ = fs::remove_dir_all(&dir);
    }
}
