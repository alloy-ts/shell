//! Built-in commands implementation for Bun-compatible shell.
//! Cross-platform native implementations:
//! echo, pwd, cd, ls, rm, cat, touch, mkdir, which, mv, exit, true, false, yes, seq, dirname, basename.

use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::path::{Component, Path, PathBuf};

/// Hard output/input bound for filesystem builtins, matching the
/// gateway executor's 1 MiB cap. Reads stream or stop at this bound;
/// a huge file in the cwd root must not OOM the host process.
pub const MAX_BUILTIN_BYTES: usize = 1024 * 1024;
/// Total bytes one grep/wc invocation may scan across all its file (and
/// stdin) inputs. Their output is already capped at MAX_BUILTIN_BYTES,
/// but without this a multi-GB file (or many files) could keep the
/// worker busy scanning long after the output bound is satisfied.
/// Exceeding it is an error (non-zero exit), never a silent truncation.
pub const MAX_SCAN_BYTES: usize = 64 * 1024 * 1024;
const MAX_SEQ_COUNT: i128 = 100_000;

/// Open `path` for reading without following a final-component symlink
/// (O_NOFOLLOW on Unix) and reject anything that is not a regular file.
///
/// Callers resolve the path through `confined_path` first, so a legitimate
/// in-root symlink has already been resolved to its in-root target; a
/// symlink still present at open time is one swapped in after that check
/// and must not be followed. O_NONBLOCK (Unix) keeps the open itself from
/// blocking on a FIFO with no writer, and the regular-file check then
/// rejects FIFOs/devices/directories before any read can block the worker.
pub fn open_regular_nofollow(path: &Path) -> std::io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = opts.open(path)?;
    if !f.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok(f)
}

/// Read at most `cap` bytes; Err(()) if the file is larger than cap.
pub fn read_capped(path: &Path, cap: usize) -> std::result::Result<Vec<u8>, String> {
    let mut f = open_regular_nofollow(path).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = f.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        if out.len() + n > cap {
            return Err(format!("file exceeds {} byte limit", cap));
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

/// Write (truncate or append) refusing to follow a final-component symlink
/// (O_NOFOLLOW on Unix): closes the check-then-open race where the target
/// is swapped for a link after confined_path resolved it.
///
/// O_NONBLOCK (Unix) keeps the open itself from blocking on a FIFO with
/// no reader, and the regular-file check then rejects FIFOs/devices
/// before any write can block the worker or reach a device — the write
/// counterpart of `open_regular_nofollow`. An existing non-regular
/// target is rejected before the open (symlink_metadata, so a link is
/// rejected as itself) so a FIFO reader is not even handed an EOF and
/// a device is not opened; the post-open check stays authoritative for
/// a target created/swapped in between. Truncation is deferred to
/// `set_len(0)` after that check so a non-regular target is never
/// truncated at open time; for a regular file the result is identical
/// (the fresh fd's offset is 0). O_NONBLOCK has no effect on regular
/// files, so normal write/append/truncate are unchanged.
pub fn write_nofollow(path: &Path, bytes: &[u8], append: bool) -> std::io::Result<()> {
    use std::io::Write;
    if let Ok(meta) = path.symlink_metadata()
        && !meta.is_file()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let mut opts = fs::OpenOptions::new();
    opts.create(true).write(true);
    if append {
        opts.append(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // libc carries the correct value per target_os/target_arch
        // (the previous hardcoded pair was wrong off Linux/macOS:
        // FreeBSD uses the macOS value, some Linux arches differ).
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut f = opts.open(path)?;
    if !f.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    if !append {
        f.set_len(0)?;
    }
    f.write_all(bytes)
}

fn canonical_root(cwd: &Path) -> PathBuf {
    fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf())
}

pub struct BuiltinResult {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

fn denied_path(target: &str) -> String {
    format!("path outside shell cwd is not allowed: {target}")
}

/// Resolve `target` strictly inside the shell's cwd.
///
/// Rejects absolute paths, `..` traversal, and symlinks (in the longest
/// existing ancestor) that resolve outside the root. This is the single
/// permission check used by every filesystem-touching builtin and by VM
/// redirections — nothing gets to open a path outside the shell root.
pub fn confined_path(cwd: &Path, target: &str) -> std::result::Result<PathBuf, String> {
    let root = fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    let rel = Path::new(target);
    if rel.is_absolute() {
        return Err(denied_path(target));
    }

    let mut joined = root.clone();
    for comp in rel.components() {
        match comp {
            Component::Normal(c) => joined.push(c),
            Component::CurDir => {}
            Component::ParentDir => {
                if !joined.pop() || !joined.starts_with(&root) {
                    return Err(denied_path(target));
                }
            }
            _ => return Err(denied_path(target)),
        }
    }

    // Resolve symlinks in the longest existing ancestor so a link inside cwd
    // cannot point out of the sandbox.
    let mut ancestor = joined.as_path();
    while ancestor.symlink_metadata().is_err() {
        match ancestor.parent() {
            Some(parent) => ancestor = parent,
            None => return Err(denied_path(target)),
        }
    }
    let canonical = fs::canonicalize(ancestor).map_err(|_| denied_path(target))?;
    let suffix = joined.strip_prefix(ancestor).unwrap_or(Path::new(""));
    // `canonical.join("")` adds a trailing slash on Unix, which turns an
    // existing regular file into an ENOTDIR path. Return the canonical path
    // directly when there is no remaining suffix.
    let final_path = if suffix.as_os_str().is_empty() {
        canonical
    } else {
        canonical.join(suffix)
    };
    if final_path.starts_with(&root) {
        Ok(final_path)
    } else {
        Err(denied_path(target))
    }
}

/// Like confined_path but does NOT resolve a final-component symlink:
/// rm/mv must act on the link itself, not its target. Parent components
/// are canonicalised and must stay inside root; a dangling final link is
/// returned as-is (removing/moving it is safe), while a dangling link in
/// a parent component fails canonicalize and is denied.
pub fn confined_path_link(cwd: &Path, target: &str) -> std::result::Result<PathBuf, String> {
    let root = fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    let rel = Path::new(target);
    if rel.is_absolute() {
        return Err(denied_path(target));
    }
    let mut joined = root.clone();
    for comp in rel.components() {
        match comp {
            Component::Normal(c) => joined.push(c),
            Component::CurDir => {}
            Component::ParentDir => {
                if !joined.pop() || !joined.starts_with(&root) {
                    return Err(denied_path(target));
                }
            }
            _ => return Err(denied_path(target)),
        }
    }
    if joined == root {
        return Ok(root);
    }
    let parent = joined.parent().ok_or_else(|| denied_path(target))?;
    let name = joined.file_name().ok_or_else(|| denied_path(target))?;
    // Canonicalise parent via its longest present ancestor (symlink_metadata,
    // so a dangling parent link is present and canonicalize then fails).
    let mut ancestor = parent;
    while ancestor.symlink_metadata().is_err() {
        match ancestor.parent() {
            Some(p) => ancestor = p,
            None => return Err(denied_path(target)),
        }
    }
    let canonical = fs::canonicalize(ancestor).map_err(|_| denied_path(target))?;
    let suffix = parent.strip_prefix(ancestor).unwrap_or(Path::new(""));
    let final_parent = if suffix.as_os_str().is_empty() {
        canonical
    } else {
        canonical.join(suffix)
    };
    if !final_parent.starts_with(&root) {
        return Err(denied_path(target));
    }
    Ok(final_parent.join(name))
}

fn path_denied(command: &str, target: &str) -> BuiltinResult {
    BuiltinResult {
        exit_code: 1,
        stdout: Vec::new(),
        stderr: format!("{command}: {}\n", denied_path(target)).into_bytes(),
    }
}

/// Resolve protected paths to canonical form (longest existing ancestor
/// canonicalised, suffix appended) so comparisons match confined_path output.
pub fn resolve_protected(paths: &[String]) -> Vec<PathBuf> {
    paths
        .iter()
        .map(|p| {
            let path = Path::new(p);
            let mut ancestor = path;
            while ancestor.symlink_metadata().is_err() {
                match ancestor.parent() {
                    Some(parent) => ancestor = parent,
                    None => break,
                }
            }
            match fs::canonicalize(ancestor) {
                Ok(canon) => {
                    let suffix = path.strip_prefix(ancestor).unwrap_or(Path::new(""));
                    if suffix.as_os_str().is_empty() {
                        canon
                    } else {
                        canon.join(suffix)
                    }
                }
                Err(_) => path.to_path_buf(),
            }
        })
        .collect()
}

/// A write target is protected if it equals, is inside, or is an ancestor
/// of any protected path (deleting/renaming a parent destroys the child).
pub fn is_protected(target: &Path, protected: &[PathBuf]) -> bool {
    protected
        .iter()
        .any(|p| target == p || target.starts_with(p) || p.starts_with(target))
}

/// Directory segments whose whole subtree is secret material, aligned
/// with the gate risk classifier (`.ssh`, `.gnupg`, `.aws`, `.azure`,
/// `.kube`, password store, macOS keychains).
const SECRET_DIR_SEGMENTS: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".aws",
    ".azure",
    ".kube",
    ".password-store",
    "keychain",
    "keychains",
];

/// Whether one path segment names secret material, case-insensitively
/// (case-insensitive filesystems make `.ENV` and `.env` the same file).
/// Aligned with the gate risk patterns: env files (`.env`, `.env.*`,
/// `*.env`), key/certificate material, private-key names (the `.pub`
/// public half is not secret), credential files (`.netrc`, `.npmrc`,
/// `.git-credentials`, `secrets.json|yaml`, `credentials[.json|yaml]`).
/// Deliberately narrower than a substring heuristic: `token.rs` or
/// `secret.rs` source files stay readable.
fn is_secret_segment(segment: &str) -> bool {
    let s = segment.to_ascii_lowercase();
    if s == ".env" || s.starts_with(".env.") || s.ends_with(".env") {
        return true;
    }
    if [".pem", ".key", ".p12", ".pfx", ".keystore", ".jks"]
        .iter()
        .any(|ext| s.ends_with(ext))
    {
        return true;
    }
    if ["id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"]
        .iter()
        .any(|prefix| s.starts_with(prefix))
        && !s.ends_with(".pub")
    {
        return true;
    }
    if matches!(s.as_str(), ".netrc" | ".npmrc" | ".git-credentials") {
        return true;
    }
    let stem = s.strip_prefix('.').unwrap_or(&s);
    ["secret", "secrets", "credential", "credentials"]
        .iter()
        .any(|name| {
            stem == *name
                || stem == format!("{name}.json")
                || stem == format!("{name}.yaml")
                || stem == format!("{name}.yml")
        })
}

/// Whether reading `resolved` (already through `confined_path`, so
/// symlinks are resolved to their in-root target) would read secret
/// material. This is the alias defence: `cat alias` where
/// `alias -> .env` resolves to `.env` and is denied exactly like
/// `cat .env`, which the gate risk classifier would hard-deny by name
/// but an innocuous alias name slips past. Checked on the components
/// relative to the cwd root, plus the root itself sitting inside a
/// secret directory (cwd = `~/.ssh` must not make `cat config` safe).
/// Pair rules cover `.git/config` (may embed credentials; other
/// `.git/*` stays readable), `.docker/config.json`, `.config/gcloud`.
pub fn is_secret_read_path(resolved: &Path, cwd: &Path) -> bool {
    let root = canonical_root(cwd);
    let root_segments: Vec<String> = root
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().to_ascii_lowercase()),
            _ => None,
        })
        .collect();
    if root_segments
        .iter()
        .any(|s| SECRET_DIR_SEGMENTS.contains(&s.as_str()))
        || secret_pair(&root_segments)
    {
        return true;
    }
    let relative = resolved.strip_prefix(&root).unwrap_or(resolved);
    let segments: Vec<String> = relative
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().to_ascii_lowercase()),
            _ => None,
        })
        .collect();
    segments
        .iter()
        .any(|s| SECRET_DIR_SEGMENTS.contains(&s.as_str()) || is_secret_segment(s))
        || secret_pair(&segments)
}

fn secret_pair(segments: &[String]) -> bool {
    segments.windows(2).any(|pair| {
        matches!(
            (pair[0].as_str(), pair[1].as_str()),
            (".git", "config") | (".docker", "config.json") | (".config", "gcloud")
        )
    })
}

/// Generic denial: names the user-supplied argument, never the
/// resolved target, so `cat alias` does not disclose what `alias`
/// points at beyond the fact that it is secret material.
fn secret_denied(command: &str, target: &str) -> BuiltinResult {
    BuiltinResult {
        exit_code: 1,
        stdout: Vec::new(),
        stderr: format!("{command}: {target}: refusing to read secret path\n").into_bytes(),
    }
}

/// `confined_path` plus the secret-read denial, for every builtin
/// that reads file content (cat/grep/wc/awk) or stats an explicitly
/// named target (ls). Listing a non-secret directory that merely
/// contains a secret name is still allowed: names are not content.
fn confined_read_path(
    command: &str,
    cwd: &Path,
    target: &str,
) -> std::result::Result<PathBuf, BuiltinResult> {
    let path = confined_path(cwd, target).map_err(|_| path_denied(command, target))?;
    if is_secret_read_path(&path, cwd) {
        return Err(secret_denied(command, target));
    }
    Ok(path)
}

fn protected_denied(command: &str, target: &Path) -> BuiltinResult {
    BuiltinResult {
        exit_code: 1,
        stdout: Vec::new(),
        stderr: format!(
            "{command}: refusing to modify protected path {}\n",
            target.display()
        )
        .into_bytes(),
    }
}

pub fn is_builtin(name: &str) -> bool {
    name == "repo"
        || name == "git"
        || fusevm::shell_builtins::is_builtin(name)
        || matches!(
            name,
            "echo"
                | "pwd"
                | "cd"
                | "ls"
                | "rm"
                | "cat"
                | "grep"
                | "wc"
                | "touch"
                | "mkdir"
                | "which"
                | "mv"
                | "exit"
                | "true"
                | "false"
                | "yes"
                | "seq"
                | "dirname"
                | "basename"
                | "awk"
        )
}

/// `git_executable` is the absolute path from `allowHostExecutables["git"]`.
/// The repo/git builtins are the only builtins that spawn a process, so they
/// must be gated by the same allowlist as any other external command.
pub fn run_builtin(
    name: &str,
    args: &[String],
    stdin_data: &[u8],
    cwd: &Path,
    git_executable: Option<&str>,
    protected: &[PathBuf],
) -> Option<BuiltinResult> {
    match name {
        "repo" | "git" => Some(crate::shell::repo_builtin::builtin_repo(
            args,
            cwd,
            git_executable,
            protected,
        )),
        "echo" => Some(builtin_echo(args)),
        "pwd" => Some(builtin_pwd(cwd)),
        "cd" => Some(builtin_cd(args, cwd)),
        "ls" => Some(builtin_ls(args, cwd)),
        "rm" => Some(builtin_rm(args, cwd, protected)),
        "cat" => Some(builtin_cat(args, stdin_data, cwd)),
        "grep" => Some(builtin_grep(args, stdin_data, cwd)),
        "wc" => Some(builtin_wc(args, stdin_data, cwd)),
        "touch" => Some(builtin_touch(args, cwd, protected)),
        "mkdir" => Some(builtin_mkdir(args, cwd, protected)),
        "which" => Some(builtin_which(args)),
        "mv" => Some(builtin_mv(args, cwd, protected)),
        "exit" => Some(builtin_exit(args)),
        "true" => Some(BuiltinResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
        }),
        "false" => Some(BuiltinResult {
            exit_code: 1,
            stdout: Vec::new(),
            stderr: Vec::new(),
        }),
        "yes" => Some(builtin_yes(args)),
        "seq" => Some(builtin_seq(args)),
        "dirname" => Some(builtin_dirname(args)),
        "basename" => Some(builtin_basename(args)),
        "awk" => Some(builtin_awk(args, stdin_data, cwd)),
        _ => None,
    }
}

fn builtin_echo(args: &[String]) -> BuiltinResult {
    let mut no_newline = false;
    let mut start_idx = 0;
    if let Some(first) = args.first() {
        if first == "-n" {
            no_newline = true;
            start_idx = 1;
        }
    }

    let text = args[start_idx..].join(" ");
    let mut stdout = text.into_bytes();
    if !no_newline {
        stdout.push(b'\n');
    }

    BuiltinResult {
        exit_code: 0,
        stdout,
        stderr: Vec::new(),
    }
}

enum AwkPrintItem {
    Field(usize),
    FieldNF,
    StringLiteral(String),
    VarNR,
    VarNF,
}

fn parse_awk_print_action(body: &str) -> Option<Vec<AwkPrintItem>> {
    let trimmed = body.trim();
    let action_str = if trimmed.starts_with('{') && trimmed.ends_with('}') {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    }
    .trim();

    if !action_str.starts_with("print") {
        return None;
    }

    let args_str = action_str[5..].trim();
    if args_str.is_empty() {
        return Some(vec![AwkPrintItem::Field(0)]); // print with no args defaults to print $0
    }

    // Split args by comma respecting quotes
    let mut items = Vec::new();
    let mut current = String::new();
    let mut in_quote = false;

    for c in args_str.chars() {
        match c {
            '"' => {
                in_quote = !in_quote;
                current.push(c);
            }
            ',' if !in_quote => {
                items.push(current.trim().to_string());
                current.clear();
            }
            _ => current.push(c),
        }
    }
    if !current.trim().is_empty() {
        items.push(current.trim().to_string());
    }

    let mut print_items = Vec::new();
    for item in items {
        if item.starts_with('"') && item.ends_with('"') && item.len() >= 2 {
            let lit = item[1..item.len() - 1].to_string();
            print_items.push(AwkPrintItem::StringLiteral(lit));
        } else if let Some(field_num_str) = item.strip_prefix('$') {
            if let Ok(idx) = field_num_str.trim().parse::<usize>() {
                print_items.push(AwkPrintItem::Field(idx));
            } else if field_num_str.trim() == "NF" {
                print_items.push(AwkPrintItem::FieldNF);
            } else {
                return None;
            }
        } else if item == "NR" {
            print_items.push(AwkPrintItem::VarNR);
        } else if item == "NF" {
            print_items.push(AwkPrintItem::VarNF);
        } else if let Ok(idx) = item.parse::<usize>() {
            print_items.push(AwkPrintItem::StringLiteral(idx.to_string()));
        } else {
            return None;
        }
    }

    Some(print_items)
}

fn builtin_awk(args: &[String], stdin_data: &[u8], cwd: &Path) -> BuiltinResult {
    let mut field_sep: Option<String> = None;
    let mut script: Option<String> = None;
    let mut files = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "-F" {
            if i + 1 < args.len() {
                field_sep = Some(args[i + 1].clone());
                i += 2;
                continue;
            } else {
                return BuiltinResult {
                    exit_code: 2,
                    stdout: Vec::new(),
                    stderr: b"awk: option requires an argument: -F\n".to_vec(),
                };
            }
        } else if arg.starts_with("-F") && arg.len() > 2 {
            field_sep = Some(arg[2..].to_string());
            i += 1;
            continue;
        } else if script.is_none() {
            script = Some(arg.clone());
            i += 1;
        } else {
            files.push(arg.clone());
            i += 1;
        }
    }

    let script = match script {
        Some(s) => s,
        None => {
            return BuiltinResult {
                exit_code: 2,
                stdout: Vec::new(),
                stderr: b"awk: no program given\n".to_vec(),
            };
        }
    };

    let print_items = match parse_awk_print_action(&script) {
        Some(items) => items,
        None => {
            return BuiltinResult {
                exit_code: 2,
                stdout: Vec::new(),
                stderr: format!("awk: unsupported awk script: {}\n", script).into_bytes(),
            };
        }
    };

    // Inputs are capped in total at MAX_BUILTIN_BYTES (the previous
    // fs::read_to_string loaded whole files unbounded), secret-named
    // resolved targets are denied like every other read builtin, and
    // read_capped rejects FIFOs/devices/swapped-in symlinks.
    if stdin_data.len() > MAX_BUILTIN_BYTES {
        return BuiltinResult {
            exit_code: 1,
            stdout: Vec::new(),
            stderr: format!("awk: input exceeds {} byte limit\n", MAX_BUILTIN_BYTES).into_bytes(),
        };
    }
    let mut inputs = Vec::new();
    let mut input_bytes: usize = 0;
    if files.is_empty() || (files.len() == 1 && files[0] == "-") {
        inputs.push(String::from_utf8_lossy(stdin_data).to_string());
    } else {
        for file in &files {
            if file == "-" {
                input_bytes += stdin_data.len();
                if input_bytes > MAX_BUILTIN_BYTES {
                    return BuiltinResult {
                        exit_code: 1,
                        stdout: Vec::new(),
                        stderr: format!("awk: input exceeds {} byte limit\n", MAX_BUILTIN_BYTES)
                            .into_bytes(),
                    };
                }
                inputs.push(String::from_utf8_lossy(stdin_data).to_string());
            } else {
                let path = match confined_read_path("awk", cwd, file) {
                    Ok(p) => p,
                    Err(denied) => return denied,
                };
                match read_capped(&path, MAX_BUILTIN_BYTES - input_bytes)
                    .and_then(|bytes| String::from_utf8(bytes).map_err(|e| e.to_string()))
                {
                    Ok(content) => {
                        input_bytes += content.len();
                        inputs.push(content);
                    }
                    Err(e) => {
                        return BuiltinResult {
                            exit_code: 1,
                            stdout: Vec::new(),
                            stderr: format!("awk: {}: {}\n", file, e).into_bytes(),
                        };
                    }
                }
            }
        }
    }

    let mut stdout = Vec::new();
    let mut nr = 0;

    for content in inputs {
        for line in content.lines() {
            nr += 1;
            let fields: Vec<&str> = if let Some(ref sep) = field_sep {
                line.split(sep.as_str()).collect()
            } else {
                line.split_whitespace().collect()
            };
            let nf = fields.len();

            let mut out_parts = Vec::new();
            for item in &print_items {
                match item {
                    AwkPrintItem::Field(0) => {
                        out_parts.push(line.to_string());
                    }
                    AwkPrintItem::Field(idx) => {
                        if *idx >= 1 && *idx <= nf {
                            out_parts.push(fields[*idx - 1].to_string());
                        } else {
                            out_parts.push(String::new());
                        }
                    }
                    AwkPrintItem::FieldNF => {
                        if nf >= 1 {
                            out_parts.push(fields[nf - 1].to_string());
                        } else {
                            out_parts.push(String::new());
                        }
                    }
                    AwkPrintItem::StringLiteral(lit) => {
                        out_parts.push(lit.clone());
                    }
                    AwkPrintItem::VarNR => {
                        out_parts.push(nr.to_string());
                    }
                    AwkPrintItem::VarNF => {
                        out_parts.push(nf.to_string());
                    }
                }
            }

            let line_out = out_parts.join(" ");
            if stdout.len() + line_out.len() + 1 > MAX_BUILTIN_BYTES {
                return BuiltinResult {
                    exit_code: 1,
                    stdout: Vec::new(),
                    stderr: format!("awk: output exceeds {} byte limit\n", MAX_BUILTIN_BYTES)
                        .into_bytes(),
                };
            }
            stdout.extend_from_slice(line_out.as_bytes());
            stdout.push(b'\n');
        }
    }

    BuiltinResult {
        exit_code: 0,
        stdout,
        stderr: Vec::new(),
    }
}

fn builtin_pwd(cwd: &Path) -> BuiltinResult {
    let path_str = cwd.to_string_lossy().to_string();
    let mut stdout = path_str.into_bytes();
    stdout.push(b'\n');

    BuiltinResult {
        exit_code: 0,
        stdout,
        stderr: Vec::new(),
    }
}

fn builtin_cd(args: &[String], cwd: &Path) -> BuiltinResult {
    let target = if let Some(first) = args.first() {
        match confined_path(cwd, first) {
            Ok(p) => p,
            Err(_) => return path_denied("cd", first),
        }
    } else {
        dirs_home()
    };

    if target.is_dir() {
        BuiltinResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
        }
    } else {
        BuiltinResult {
            exit_code: 1,
            stdout: Vec::new(),
            stderr: format!("cd: no such file or directory: {}\n", target.display()).into_bytes(),
        }
    }
}

fn dirs_home() -> PathBuf {
    std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/"))
}

fn builtin_ls(args: &[String], cwd: &Path) -> BuiltinResult {
    let mut long_format = false;
    let mut all = false;
    let mut paths = Vec::new();

    for arg in args {
        if arg.starts_with('-') && arg.len() > 1 {
            for c in arg.chars().skip(1) {
                if c == 'l' {
                    long_format = true;
                } else if c == 'a' {
                    all = true;
                }
            }
        } else {
            paths.push(arg.as_str());
        }
    }

    let target_paths = if paths.is_empty() {
        vec![cwd.to_path_buf()]
    } else {
        let mut resolved = Vec::new();
        for p in paths {
            // An explicitly named secret target (or alias to one) is
            // denied, metadata included; listing a directory that
            // merely contains secret names stays allowed.
            match confined_read_path("ls", cwd, p) {
                Ok(path) => resolved.push(path),
                Err(denied) => return denied,
            }
        }
        resolved
    };

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit_code = 0;

    for path in target_paths {
        if path.is_file() {
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            if stdout.len() + name.len() + 1 > MAX_BUILTIN_BYTES {
                return BuiltinResult {
                    exit_code: 1,
                    stdout: Vec::new(),
                    stderr: format!("ls: output exceeds {} byte limit\n", MAX_BUILTIN_BYTES)
                        .into_bytes(),
                };
            }
            stdout.extend_from_slice(name.as_bytes());
            stdout.push(b'\n');
        } else if let Ok(entries) = fs::read_dir(&path) {
            let mut names = Vec::new();
            let mut collected: usize = 0;
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if !all && name.starts_with('.') {
                    continue;
                }
                collected += name.len() + 16;
                if collected > MAX_BUILTIN_BYTES {
                    return BuiltinResult {
                        exit_code: 1,
                        stdout: Vec::new(),
                        stderr: format!("ls: output exceeds {} byte limit\n", MAX_BUILTIN_BYTES)
                            .into_bytes(),
                    };
                }
                names.push((name, entry));
            }
            names.sort_by(|a, b| a.0.cmp(&b.0));

            for (name, entry) in names {
                let line = if long_format {
                    // symlink_metadata: never follow the link, so a link
                    // pointing outside the root leaks neither the target's
                    // size nor its existence via stat success/failure.
                    let meta = entry.path().symlink_metadata().ok();
                    let len = meta.as_ref().map(|m| m.len()).unwrap_or(0);
                    format!("{:8} {}\n", len, name)
                } else {
                    format!("{name}\n")
                };
                if stdout.len() + line.len() > MAX_BUILTIN_BYTES {
                    return BuiltinResult {
                        exit_code: 1,
                        stdout: Vec::new(),
                        stderr: format!("ls: output exceeds {} byte limit\n", MAX_BUILTIN_BYTES)
                            .into_bytes(),
                    };
                }
                stdout.extend_from_slice(line.as_bytes());
            }
        } else {
            exit_code = 1;
            let err = format!(
                "ls: cannot access '{}': No such file or directory\n",
                path.display()
            );
            stderr.extend_from_slice(err.as_bytes());
        }
    }

    BuiltinResult {
        exit_code,
        stdout,
        stderr,
    }
}

fn builtin_rm(args: &[String], cwd: &Path, protected: &[PathBuf]) -> BuiltinResult {
    let mut recursive = false;
    let mut force = false;
    let mut targets = Vec::new();

    for arg in args {
        if arg.starts_with('-') && arg.len() > 1 {
            for c in arg.chars().skip(1) {
                if c == 'r' || c == 'R' {
                    recursive = true;
                } else if c == 'f' {
                    force = true;
                }
            }
        } else {
            match confined_path_link(cwd, arg) {
                Ok(path) => targets.push(path),
                Err(_) => return path_denied("rm", arg),
            }
        }
    }

    // Refuse removing the cwd root itself (`.`, `./`, `sub/..`, or a
    // symlink resolving to it): one approved command must not delete
    // the whole workspace root.
    if let Some(t) = targets.iter().find(|t| is_protected(t, protected)) {
        return protected_denied("rm", t);
    }
    let root = canonical_root(cwd);
    if targets.iter().any(|t| t == &root) {
        return BuiltinResult {
            exit_code: 1,
            stdout: Vec::new(),
            stderr: b"rm: refusing to remove cwd root\n".to_vec(),
        };
    }

    let mut exit_code = 0;
    let mut stderr = Vec::new();

    for target in targets {
        let is_real_dir = target
            .symlink_metadata()
            .map(|m| m.file_type().is_dir())
            .unwrap_or(false);
        if is_real_dir {
            if recursive {
                if let Err(e) = fs::remove_dir_all(&target) {
                    if !force {
                        exit_code = 1;
                        stderr.extend_from_slice(
                            format!("rm: {}: {}\n", target.display(), e).as_bytes(),
                        );
                    }
                }
            } else {
                exit_code = 1;
                stderr.extend_from_slice(
                    format!("rm: {}: is a directory\n", target.display()).as_bytes(),
                );
            }
        } else if target.symlink_metadata().is_ok() {
            if let Err(e) = fs::remove_file(&target) {
                if !force {
                    exit_code = 1;
                    stderr
                        .extend_from_slice(format!("rm: {}: {}\n", target.display(), e).as_bytes());
                }
            }
        } else if !force {
            exit_code = 1;
            stderr.extend_from_slice(
                format!("rm: {}: No such file or directory\n", target.display()).as_bytes(),
            );
        }
    }

    BuiltinResult {
        exit_code,
        stdout: Vec::new(),
        stderr,
    }
}

fn builtin_grep(args: &[String], stdin_data: &[u8], cwd: &Path) -> BuiltinResult {
    let mut ignore_case = false;
    let mut invert_match = false;
    let mut pattern: Option<String> = None;
    let mut files = Vec::new();

    for arg in args {
        if arg.starts_with('-') && arg.len() > 1 && !arg.starts_with("--") {
            for c in arg.chars().skip(1) {
                match c {
                    'i' => ignore_case = true,
                    'v' => invert_match = true,
                    _ => {}
                }
            }
        } else if pattern.is_none() {
            pattern = Some(arg.clone());
        } else {
            files.push(arg.as_str());
        }
    }

    let pat = match pattern {
        Some(p) => {
            if ignore_case {
                p.to_lowercase()
            } else {
                p
            }
        }
        None => {
            return BuiltinResult {
                exit_code: 2,
                stdout: Vec::new(),
                stderr: b"grep: missing pattern\n".to_vec(),
            };
        }
    };

    let check_line = |line: &str| -> bool {
        let matched = if ignore_case {
            line.to_lowercase().contains(&pat)
        } else {
            line.contains(&pat)
        };
        if invert_match { !matched } else { matched }
    };

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit_code = 1; // 1 if no line was selected

    if files.is_empty() || (files.len() == 1 && files[0] == "-") {
        if stdin_data.len() > MAX_SCAN_BYTES {
            return BuiltinResult {
                exit_code: 2,
                stdout: Vec::new(),
                stderr: format!("grep: scan exceeds {} byte limit\n", MAX_SCAN_BYTES).into_bytes(),
            };
        }
        let text = String::from_utf8_lossy(&stdin_data[..stdin_data.len().min(MAX_BUILTIN_BYTES)]);
        for line in text.lines() {
            if check_line(line) {
                if stdout.len() + line.len() + 1 > MAX_BUILTIN_BYTES {
                    break;
                }
                exit_code = 0;
                stdout.extend_from_slice(line.as_bytes());
                stdout.push(b'\n');
            }
        }
        return BuiltinResult {
            exit_code,
            stdout,
            stderr,
        };
    }

    // Total bytes scanned across every file in this invocation;
    // exceeding MAX_SCAN_BYTES stops the whole scan with exit 2
    // (matches already emitted are kept, like the output cap).
    let mut scanned: usize = 0;
    'files: for file in &files {
        let path = match confined_read_path("grep", cwd, file) {
            Ok(p) => p,
            Err(denied) => return denied,
        };
        // Stream line-by-line with a bounded line buffer and bounded
        // total output; never load the whole file. O_NOFOLLOW +
        // regular-file check: a swapped-in link is not followed and a
        // FIFO/device cannot block the worker.
        match open_regular_nofollow(&path) {
            Ok(f) => {
                let mut reader = BufReader::new(f);
                let mut raw: Vec<u8> = Vec::new();
                loop {
                    raw.clear();
                    // take() bounds allocation even for a newline-free
                    // multi-GB line, and bounds the read to one byte
                    // past the remaining scan budget so excess is
                    // detected without scanning further.
                    let take = (MAX_BUILTIN_BYTES + 1).min(MAX_SCAN_BYTES - scanned + 1);
                    match reader
                        .by_ref()
                        .take(take as u64)
                        .read_until(b'\n', &mut raw)
                    {
                        Ok(0) => break,
                        Ok(_) => {
                            scanned += raw.len();
                            if scanned > MAX_SCAN_BYTES {
                                exit_code = 2;
                                stderr.extend_from_slice(
                                    format!("grep: scan exceeds {} byte limit\n", MAX_SCAN_BYTES)
                                        .as_bytes(),
                                );
                                break 'files;
                            }
                            if raw.len() > MAX_BUILTIN_BYTES {
                                exit_code = 2;
                                stderr.extend_from_slice(
                                    format!(
                                        "grep: {}: line exceeds {} byte limit\n",
                                        file, MAX_BUILTIN_BYTES
                                    )
                                    .as_bytes(),
                                );
                                break;
                            }
                            let line = String::from_utf8_lossy(&raw);
                            let line = line.trim_end_matches(['\n', '\r']);
                            if check_line(line) {
                                exit_code = 0;
                                let out = if files.len() > 1 {
                                    format!("{}:{}\n", file, line)
                                } else {
                                    format!("{}\n", line)
                                };
                                if stdout.len() + out.len() > MAX_BUILTIN_BYTES {
                                    exit_code = 2;
                                    stderr.extend_from_slice(
                                        format!(
                                            "grep: output exceeds {} byte limit\n",
                                            MAX_BUILTIN_BYTES
                                        )
                                        .as_bytes(),
                                    );
                                    break;
                                }
                                stdout.extend_from_slice(out.as_bytes());
                            }
                        }
                        Err(e) => {
                            stderr.extend_from_slice(format!("grep: {}: {}\n", file, e).as_bytes());
                            break;
                        }
                    }
                }
            }
            Err(e) => {
                stderr.extend_from_slice(format!("grep: {}: {}\n", file, e).as_bytes());
            }
        }
    }

    BuiltinResult {
        exit_code,
        stdout,
        stderr,
    }
}

fn builtin_cat(args: &[String], stdin_data: &[u8], cwd: &Path) -> BuiltinResult {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit_code = 0;

    if args.is_empty() || (args.len() == 1 && args[0] == "-") {
        if stdin_data.len() > MAX_BUILTIN_BYTES {
            return BuiltinResult {
                exit_code: 1,
                stdout,
                stderr: format!("cat: input exceeds {} byte limit\n", MAX_BUILTIN_BYTES)
                    .into_bytes(),
            };
        }
        stdout.extend_from_slice(stdin_data);
        return BuiltinResult {
            exit_code: 0,
            stdout,
            stderr,
        };
    }

    for arg in args {
        if arg == "-" {
            if stdout.len() + stdin_data.len() > MAX_BUILTIN_BYTES {
                exit_code = 1;
                stderr.extend_from_slice(
                    format!("cat: input exceeds {} byte limit\n", MAX_BUILTIN_BYTES).as_bytes(),
                );
            } else {
                stdout.extend_from_slice(stdin_data);
            }
        } else {
            let path = match confined_read_path("cat", cwd, arg) {
                Ok(p) => p,
                Err(denied) => return denied,
            };
            match read_capped(&path, MAX_BUILTIN_BYTES - stdout.len()) {
                Ok(bytes) => stdout.extend_from_slice(&bytes),
                Err(e) => {
                    exit_code = 1;
                    stderr
                        .extend_from_slice(format!("cat: {}: {}\n", path.display(), e).as_bytes());
                }
            }
        }
    }

    BuiltinResult {
        exit_code,
        stdout,
        stderr,
    }
}

fn builtin_wc(args: &[String], stdin_data: &[u8], cwd: &Path) -> BuiltinResult {
    let mut count_lines = false;
    let mut count_words = false;
    let mut count_bytes = false;
    let mut files = Vec::new();

    for arg in args {
        if arg.starts_with('-') && arg.len() > 1 {
            for c in arg.chars().skip(1) {
                match c {
                    'l' => count_lines = true,
                    'w' => count_words = true,
                    'c' | 'm' => count_bytes = true,
                    _ => {}
                }
            }
        } else {
            files.push(arg.as_str());
        }
    }

    if !count_lines && !count_words && !count_bytes {
        count_lines = true;
        count_words = true;
        count_bytes = true;
    }

    // Streaming stats: chunked, constant memory regardless of file size.
    // `budget` is the caller's remaining MAX_SCAN_BYTES allowance for
    // this input; each read is limited to one byte past it, so excess
    // is detected (FileTooLarge) without scanning further. Partial
    // counts for an over-budget input are discarded by the caller.
    fn stats_reader<R: Read>(mut r: R, budget: usize) -> std::io::Result<(usize, usize, usize)> {
        let (mut lines, mut words, mut bytes) = (0usize, 0usize, 0usize);
        let mut in_word = false;
        let mut buf = [0u8; 8192];
        loop {
            let want = buf.len().min(budget - bytes + 1);
            let n = r.read(&mut buf[..want])?;
            if n == 0 {
                break;
            }
            bytes += n;
            if bytes > budget {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::FileTooLarge,
                    format!("scan exceeds {} byte limit", MAX_SCAN_BYTES),
                ));
            }
            for &b in &buf[..n] {
                if b == b'\n' {
                    lines += 1;
                }
                if b.is_ascii_whitespace() {
                    in_word = false;
                } else if !in_word {
                    in_word = true;
                    words += 1;
                }
            }
        }
        Ok((lines, words, bytes))
    }
    let format_counts = |lines: usize, words: usize, bytes: usize, label: &str| -> String {
        let mut parts = Vec::new();
        if count_lines {
            parts.push(format!("{:>4}", lines));
        }
        if count_words {
            parts.push(format!("{:>4}", words));
        }
        if count_bytes {
            parts.push(format!("{:>4}", bytes));
        }
        if label.is_empty() {
            parts.join(" ")
        } else {
            format!("{} {}", parts.join(" "), label)
        }
    };

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit_code = 0;

    // Total bytes scanned across every input in this invocation
    // (repeated "-" counts each time it is scanned).
    let mut scanned: usize = 0;

    if files.is_empty() || (files.len() == 1 && files[0] == "-") {
        return match stats_reader(stdin_data, MAX_SCAN_BYTES) {
            Ok((lines, words, bytes)) => {
                stdout.extend_from_slice(
                    format!("{}\n", format_counts(lines, words, bytes, "")).as_bytes(),
                );
                BuiltinResult {
                    exit_code: 0,
                    stdout,
                    stderr,
                }
            }
            Err(e) => BuiltinResult {
                exit_code: 1,
                stdout: Vec::new(),
                stderr: format!("wc: -: {}\n", e).into_bytes(),
            },
        };
    }

    for file in &files {
        if *file == "-" {
            match stats_reader(stdin_data, MAX_SCAN_BYTES - scanned) {
                Ok((l, w, b)) => {
                    scanned += b;
                    stdout
                        .extend_from_slice(format!("{}\n", format_counts(l, w, b, "-")).as_bytes());
                }
                Err(e) => {
                    exit_code = 1;
                    stderr.extend_from_slice(format!("wc: -: {}\n", e).as_bytes());
                    break;
                }
            }
        } else {
            let path = match confined_read_path("wc", cwd, file) {
                Ok(p) => p,
                Err(denied) => return denied,
            };
            let budget = MAX_SCAN_BYTES - scanned;
            match open_regular_nofollow(&path).and_then(|f| stats_reader(f, budget)) {
                Ok((l, w, b)) => {
                    scanned += b;
                    stdout.extend_from_slice(
                        format!("{}\n", format_counts(l, w, b, file)).as_bytes(),
                    );
                }
                Err(e) => {
                    exit_code = 1;
                    let over_budget = e.kind() == std::io::ErrorKind::FileTooLarge;
                    stderr.extend_from_slice(format!("wc: {}: {}\n", file, e).as_bytes());
                    // Budget exhausted: further inputs would only scan
                    // past the cap. Other per-file errors keep wc's
                    // usual continue-with-next-file behaviour.
                    if over_budget {
                        break;
                    }
                }
            }
        }
    }

    BuiltinResult {
        exit_code,
        stdout,
        stderr,
    }
}

fn builtin_touch(args: &[String], cwd: &Path, protected: &[PathBuf]) -> BuiltinResult {
    let mut exit_code = 0;
    let mut stderr = Vec::new();

    for arg in args {
        let path = match confined_path(cwd, arg) {
            Ok(p) => p,
            Err(_) => return path_denied("touch", arg),
        };
        if is_protected(&path, protected) {
            return protected_denied("touch", &path);
        }
        if let Err(e) = write_nofollow(&path, &[], true) {
            exit_code = 1;
            stderr.extend_from_slice(format!("touch: {}: {}\n", path.display(), e).as_bytes());
        }
    }

    BuiltinResult {
        exit_code,
        stdout: Vec::new(),
        stderr,
    }
}

fn builtin_mkdir(args: &[String], cwd: &Path, protected: &[PathBuf]) -> BuiltinResult {
    let mut parents = false;
    let mut targets = Vec::new();

    for arg in args {
        if arg == "-p" {
            parents = true;
        } else {
            match confined_path(cwd, arg) {
                Ok(path) => targets.push(path),
                Err(_) => return path_denied("mkdir", arg),
            }
        }
    }

    let mut exit_code = 0;
    let mut stderr = Vec::new();

    for target in targets {
        if is_protected(&target, protected) {
            return protected_denied("mkdir", &target);
        }
        let res = if parents {
            fs::create_dir_all(&target)
        } else {
            fs::create_dir(&target)
        };

        if let Err(e) = res {
            exit_code = 1;
            stderr.extend_from_slice(format!("mkdir: {}: {}\n", target.display(), e).as_bytes());
        }
    }

    BuiltinResult {
        exit_code,
        stdout: Vec::new(),
        stderr,
    }
}

fn builtin_which(args: &[String]) -> BuiltinResult {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit_code = 0;

    let path_var = std::env::var("PATH").unwrap_or_default();
    let dirs: Vec<&str> = path_var.split(':').collect();

    for arg in args {
        let mut found = false;
        for dir in &dirs {
            let p = Path::new(dir).join(arg);
            if p.is_file() {
                stdout.extend_from_slice(p.to_string_lossy().as_bytes());
                stdout.push(b'\n');
                found = true;
                break;
            }
        }
        if !found {
            exit_code = 1;
            stderr.extend_from_slice(format!("{}: not found\n", arg).as_bytes());
        }
    }

    BuiltinResult {
        exit_code,
        stdout,
        stderr,
    }
}

fn builtin_mv(args: &[String], cwd: &Path, protected: &[PathBuf]) -> BuiltinResult {
    if args.len() < 2 {
        return BuiltinResult {
            exit_code: 1,
            stdout: Vec::new(),
            stderr: b"mv: missing destination file operand\n".to_vec(),
        };
    }

    let sources = &args[..args.len() - 1];
    let dest = match confined_path_link(cwd, &args[args.len() - 1]) {
        Ok(p) => p,
        Err(_) => return path_denied("mv", &args[args.len() - 1]),
    };

    let mut exit_code = 0;
    let mut stderr = Vec::new();

    let dest_is_dir = dest
        .symlink_metadata()
        .map(|m| m.file_type().is_dir())
        .unwrap_or(false);
    if sources.len() > 1 && !dest_is_dir {
        return BuiltinResult {
            exit_code: 1,
            stdout: Vec::new(),
            stderr: format!("mv: target '{}' is not a directory\n", dest.display()).into_bytes(),
        };
    }

    let root = canonical_root(cwd);
    for src in sources {
        let src_path = match confined_path_link(cwd, src) {
            Ok(p) => p,
            Err(_) => return path_denied("mv", src),
        };
        if is_protected(&src_path, protected) {
            return protected_denied("mv", &src_path);
        }
        if src_path == root {
            return BuiltinResult {
                exit_code: 1,
                stdout: Vec::new(),
                stderr: b"mv: refusing to move cwd root\n".to_vec(),
            };
        }
        // Rename must not launder a secret into an innocuous name
        // (`mv ssh-alias/id_rsa stolen && cat stolen`), nor rename a
        // directory whose secret child is only recognised by the
        // pair rule (`.git/config`, `.docker/config.json`,
        // `.config/gcloud/...` all become innocuous after a rename).
        if let Ok(resolved) = confined_path(cwd, src) {
            let base = resolved
                .file_name()
                .map(|n| n.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            if is_secret_read_path(&resolved, cwd)
                || matches!(base.as_str(), ".git" | ".docker" | ".config")
            {
                return BuiltinResult {
                    exit_code: 1,
                    stdout: Vec::new(),
                    stderr: format!("mv: {src}: refusing to move secret path\n").into_bytes(),
                };
            }
        }
        let target_path = if dest_is_dir {
            dest.join(src_path.file_name().unwrap_or_default())
        } else {
            dest.clone()
        };

        if is_protected(&target_path, protected) {
            return protected_denied("mv", &target_path);
        }
        if is_secret_read_path(&target_path, cwd) {
            return BuiltinResult {
                exit_code: 1,
                stdout: Vec::new(),
                stderr: format!(
                    "mv: {}: refusing to move secret path\n",
                    args[args.len() - 1]
                )
                .into_bytes(),
            };
        }
        if let Err(e) = fs::rename(&src_path, &target_path) {
            exit_code = 1;
            stderr.extend_from_slice(format!("mv: {}: {}\n", src_path.display(), e).as_bytes());
        }
    }

    BuiltinResult {
        exit_code,
        stdout: Vec::new(),
        stderr,
    }
}

fn builtin_exit(args: &[String]) -> BuiltinResult {
    let code = args
        .first()
        .and_then(|s| s.parse::<i32>().ok())
        .unwrap_or(0);
    BuiltinResult {
        exit_code: code,
        stdout: Vec::new(),
        stderr: Vec::new(),
    }
}

fn builtin_yes(args: &[String]) -> BuiltinResult {
    let msg = if args.is_empty() { "y" } else { &args[0] };
    // Generate a reasonable finite chunk for shell buffer, bounded by
    // MAX_BUILTIN_BYTES: 100 repetitions of a long argument must not
    // allocate past the builtin cap before the VM output cap sees it.
    if msg.len() + 1 > MAX_BUILTIN_BYTES {
        return BuiltinResult {
            exit_code: 1,
            stdout: Vec::new(),
            stderr: format!("yes: output exceeds {} byte limit\n", MAX_BUILTIN_BYTES).into_bytes(),
        };
    }
    let repetitions = 100.min(MAX_BUILTIN_BYTES / (msg.len() + 1));
    let mut stdout = Vec::with_capacity(repetitions * (msg.len() + 1));
    for _ in 0..repetitions {
        stdout.extend_from_slice(msg.as_bytes());
        stdout.push(b'\n');
    }
    BuiltinResult {
        exit_code: 0,
        stdout,
        stderr: Vec::new(),
    }
}

fn builtin_seq(args: &[String]) -> BuiltinResult {
    if args.is_empty() {
        return BuiltinResult {
            exit_code: 1,
            stdout: Vec::new(),
            stderr: b"seq: missing operand\n".to_vec(),
        };
    }

    let (start, step, end) = match args.len() {
        1 => (1i64, 1i64, args[0].parse::<i64>().unwrap_or(1)),
        2 => (
            args[0].parse::<i64>().unwrap_or(1),
            1i64,
            args[1].parse::<i64>().unwrap_or(1),
        ),
        _ => (
            args[0].parse::<i64>().unwrap_or(1),
            args[1].parse::<i64>().unwrap_or(1),
            args[2].parse::<i64>().unwrap_or(1),
        ),
    };

    if step == 0 {
        return BuiltinResult {
            exit_code: 1,
            stdout: Vec::new(),
            stderr: b"seq: step must not be zero\n".to_vec(),
        };
    }
    // Precompute count in i128 so huge ranges refuse before allocating.
    let count: i128 = if step > 0 && end >= start {
        (end as i128 - start as i128) / step as i128 + 1
    } else if step < 0 && end <= start {
        (start as i128 - end as i128) / (-(step as i128)) + 1
    } else {
        0
    };
    if count > MAX_SEQ_COUNT {
        return BuiltinResult {
            exit_code: 1,
            stdout: Vec::new(),
            stderr: format!("seq: range exceeds {} values\n", MAX_SEQ_COUNT).into_bytes(),
        };
    }
    let mut stdout = Vec::new();
    let mut curr = start;
    for _ in 0..count {
        stdout.extend_from_slice(format!("{}\n", curr).as_bytes());
        if stdout.len() > MAX_BUILTIN_BYTES {
            return BuiltinResult {
                exit_code: 1,
                stdout: Vec::new(),
                stderr: format!("seq: output exceeds {} byte limit\n", MAX_BUILTIN_BYTES)
                    .into_bytes(),
            };
        }
        match curr.checked_add(step) {
            Some(n) => curr = n,
            None => break,
        }
    }

    BuiltinResult {
        exit_code: 0,
        stdout,
        stderr: Vec::new(),
    }
}

fn builtin_dirname(args: &[String]) -> BuiltinResult {
    if args.is_empty() {
        return BuiltinResult {
            exit_code: 1,
            stdout: Vec::new(),
            stderr: b"dirname: missing operand\n".to_vec(),
        };
    }

    let mut stdout = Vec::new();
    for arg in args {
        let p = Path::new(arg);
        let dir = p.parent().unwrap_or_else(|| Path::new("."));
        let dir_str = if dir.as_os_str().is_empty() {
            "."
        } else {
            dir.to_str().unwrap_or(".")
        };
        stdout.extend_from_slice(format!("{}\n", dir_str).as_bytes());
    }

    BuiltinResult {
        exit_code: 0,
        stdout,
        stderr: Vec::new(),
    }
}

fn builtin_basename(args: &[String]) -> BuiltinResult {
    if args.is_empty() {
        return BuiltinResult {
            exit_code: 1,
            stdout: Vec::new(),
            stderr: b"basename: missing operand\n".to_vec(),
        };
    }

    let p = Path::new(&args[0]);
    let name = p.file_name().unwrap_or_default().to_string_lossy();
    let res = if args.len() > 1 && name.ends_with(&args[1]) {
        &name[..name.len() - args[1].len()]
    } else {
        &name
    };

    BuiltinResult {
        exit_code: 0,
        stdout: format!("{}\n", res).into_bytes(),
        stderr: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("shell-confine-{}-{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn confines_paths_inside_cwd() {
        let root = temp_root("inside");
        fs::create_dir_all(root.join("a/b")).unwrap();
        // macOS temp dir is reached through /var -> /private/var, so compare
        // against the canonicalized root that confined_path returns.
        let canonical = fs::canonicalize(&root).unwrap();
        assert_eq!(
            confined_path(&root, "a/b/c.txt").unwrap(),
            canonical.join("a/b/c.txt")
        );
        assert_eq!(confined_path(&root, "./a").unwrap(), canonical.join("a"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_absolute_paths() {
        let root = temp_root("absolute");
        assert!(confined_path(&root, "/etc/passwd").is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_parent_traversal() {
        let root = temp_root("traversal");
        assert!(confined_path(&root, "../escape").is_err());
        assert!(confined_path(&root, "a/../../escape").is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_escape() {
        use std::os::unix::fs::symlink;

        let root = temp_root("symlink");
        let outside = temp_root("symlink-outside");
        symlink(&outside, root.join("link")).unwrap();
        assert!(confined_path(&root, "link/secret").is_err());
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(outside).unwrap();
    }
    #[test]
    fn rm_and_mv_refuse_cwd_root() {
        let root = temp_root("root-guard");
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("keep.txt"), "x").unwrap();
        for target in [".", "./", "sub/.."] {
            let r = builtin_rm(&["-rf".to_string(), target.to_string()], &root, &[]);
            assert_eq!(r.exit_code, 1, "rm {target}");
            assert!(root.join("keep.txt").exists());
        }
        let r = builtin_mv(&[".".to_string(), "sub".to_string()], &root, &[]);
        assert_eq!(r.exit_code, 1);
        assert!(root.join("keep.txt").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn dangling_symlink_write_denied_new_file_allowed() {
        use std::os::unix::fs::symlink;
        let root = temp_root("dangling");
        let outside = temp_root("dangling-outside");
        // Dangling link to a not-yet-existing outside file.
        symlink(outside.join("newfile"), root.join("link")).unwrap();
        assert!(confined_path(&root, "link").is_err());
        let r = builtin_touch(&["link".to_string()], &root, &[]);
        assert_eq!(r.exit_code, 1);
        assert!(!outside.join("newfile").exists());
        // Dangling link into a protected dir inside root.
        let pkg = root.join("shell");
        fs::create_dir_all(&pkg).unwrap();
        symlink(pkg.join("rules.json"), root.join("plink")).unwrap();
        assert!(confined_path(&root, "plink").is_err());
        // Plain new file still allowed.
        assert!(confined_path(&root, "fresh.txt").is_ok());
        let r = builtin_touch(&["fresh.txt".to_string()], &root, &[]);
        assert_eq!(r.exit_code, 0);
        assert!(root.join("fresh.txt").exists());
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(outside).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn mv_created_dangling_link_denied_and_rm_link_keeps_target() {
        use std::os::unix::fs::symlink;
        let root = temp_root("mvlink");
        fs::create_dir_all(root.join("p/q")).unwrap();
        // p/q/l -> ../../newfile resolves inside root (root/newfile);
        // moving p/q to q makes it q/l -> ../../newfile = outside root.
        symlink("../../newfile", root.join("p/q/l")).unwrap();
        let r = builtin_mv(&["p/q".to_string(), "q".to_string()], &root, &[]);
        assert_eq!(r.exit_code, 0, "{}", String::from_utf8_lossy(&r.stderr));
        assert!(confined_path(&root, "q/l").is_err());
        let r = builtin_touch(&["q/l".to_string()], &root, &[]);
        assert_eq!(r.exit_code, 1);
        assert!(!root.parent().unwrap().join("newfile").exists());
        // rm of a link removes the link, not the target.
        fs::write(root.join("real.txt"), "keep").unwrap();
        symlink("real.txt", root.join("alias")).unwrap();
        let r = builtin_rm(&["alias".to_string()], &root, &[]);
        assert_eq!(r.exit_code, 0);
        assert_eq!(fs::read_to_string(root.join("real.txt")).unwrap(), "keep");
        assert!(root.join("alias").symlink_metadata().is_err());
        // mv of a link moves the link itself.
        symlink("real.txt", root.join("alias2")).unwrap();
        let r = builtin_mv(&["alias2".to_string(), "moved".to_string()], &root, &[]);
        assert_eq!(r.exit_code, 0);
        assert!(
            root.join("moved")
                .symlink_metadata()
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_to_string(root.join("real.txt")).unwrap(), "keep");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn cat_grep_seq_are_bounded() {
        let root = temp_root("bounds");
        // Sparse 4 MiB file: cat refuses bounded, grep streams, wc counts.
        let f = fs::File::create(root.join("big.bin")).unwrap();
        f.set_len(4 * 1024 * 1024).unwrap();
        drop(f);
        let r = builtin_cat(&["big.bin".to_string()], &[], &root);
        assert_eq!(r.exit_code, 1);
        assert!(r.stdout.len() <= MAX_BUILTIN_BYTES);
        let r = builtin_wc(&["-c".to_string(), "big.bin".to_string()], &[], &root);
        assert_eq!(r.exit_code, 0);
        assert!(String::from_utf8_lossy(&r.stdout).contains("4194304"));
        fs::write(root.join("lines.txt"), "needle\nother\n").unwrap();
        let r = builtin_grep(&["needle".to_string(), "lines.txt".to_string()], &[], &root);
        assert_eq!(r.exit_code, 0);
        assert_eq!(String::from_utf8_lossy(&r.stdout), "needle\n");
        let r = builtin_seq(&["1".to_string(), "100000000".to_string()]);
        assert_eq!(r.exit_code, 1);
        assert!(r.stdout.is_empty());
        let r = builtin_seq(&["1".to_string(), "0".to_string(), "5".to_string()]);
        assert_eq!(r.exit_code, 1);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn ls_long_does_not_follow_symlinks() {
        use std::os::unix::fs::symlink;
        let root = temp_root("ls-link");
        let outside = temp_root("ls-link-outside");
        fs::write(outside.join("secret"), vec![b'x'; 10_000]).unwrap();
        symlink(outside.join("secret"), root.join("alias")).unwrap();
        fs::write(root.join("real.txt"), "hi").unwrap();
        let r = builtin_ls(&["-l".to_string()], &root);
        assert_eq!(r.exit_code, 0, "{}", String::from_utf8_lossy(&r.stderr));
        let out = String::from_utf8_lossy(&r.stdout);
        // The link reports its own length (the target path), never the
        // outside target's 10000 bytes.
        let link_len = outside.join("secret").as_os_str().len();
        assert!(out.contains(&format!("{:8} alias\n", link_len)), "{out}");
        assert!(!out.contains("10000"), "{out}");
        assert!(out.contains(&format!("{:8} real.txt\n", 2)), "{out}");
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(outside).unwrap();
    }

    #[test]
    fn ls_file_arguments_are_capped() {
        let root = temp_root("ls-cap");
        let name = "a".repeat(200);
        fs::write(root.join(&name), "x").unwrap();
        // Each file argument repeats the 200-byte name; enough of them
        // must trip the same cap the directory branch enforces.
        let args = vec![name; MAX_BUILTIN_BYTES / 200 + 2];
        let r = builtin_ls(&args, &root);
        assert_eq!(r.exit_code, 1);
        assert!(r.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&r.stderr).contains("byte limit"),
            "{}",
            String::from_utf8_lossy(&r.stderr)
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn fifo_and_symlink_reads_are_rejected_not_blocked() {
        use std::os::unix::fs::symlink;
        let root = temp_root("fifo");
        // FIFO with no writer: a plain open-for-read would block forever.
        let fifo = root.join("pipe");
        let c_path = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        assert!(read_capped(&fifo, MAX_BUILTIN_BYTES).is_err());
        for r in [
            builtin_cat(&["pipe".to_string()], &[], &root),
            builtin_grep(&["x".to_string(), "pipe".to_string()], &[], &root),
            builtin_wc(&["pipe".to_string()], &[], &root),
        ] {
            assert_ne!(r.exit_code, 0);
            assert!(
                String::from_utf8_lossy(&r.stderr).contains("not a regular file"),
                "{}",
                String::from_utf8_lossy(&r.stderr)
            );
        }
        // A final-component symlink at open time is not followed
        // (confined_path would have resolved a legitimate in-root link
        // before this point, so what remains is a swapped-in link)...
        fs::write(root.join("real.txt"), "keep").unwrap();
        symlink("real.txt", root.join("alias")).unwrap();
        assert!(read_capped(&root.join("alias"), MAX_BUILTIN_BYTES).is_err());
        assert!(write_nofollow(&root.join("alias"), b"pwn", false).is_err());
        assert_eq!(fs::read_to_string(root.join("real.txt")).unwrap(), "keep");
        // ...while the same in-root link through a builtin still works,
        // because confined_path resolves it inside the root first.
        let r = builtin_cat(&["alias".to_string()], &[], &root);
        assert_eq!(r.exit_code, 0, "{}", String::from_utf8_lossy(&r.stderr));
        assert_eq!(r.stdout, b"keep");
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn write_nofollow_rejects_fifo_and_device_normal_writes_unchanged() {
        use std::io::Read;
        use std::os::unix::fs::OpenOptionsExt;
        let root = temp_root("write-fifo");
        // Normal create / truncate / append unchanged.
        let file = root.join("out.txt");
        write_nofollow(&file, b"hello world", false).unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "hello world");
        write_nofollow(&file, b"hi", false).unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "hi");
        write_nofollow(&file, b"!", true).unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "hi!");
        write_nofollow(&file, b"", false).unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "");

        // FIFO with no reader: a plain open-for-write would block
        // forever; it is rejected instead (pre-open check, with
        // O_NONBLOCK covering a FIFO swapped in after that check).
        let fifo = root.join("pipe");
        let c_path = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        assert!(write_nofollow(&fifo, b"x", false).is_err());
        assert!(write_nofollow(&fifo, b"x", true).is_err());
        // FIFO with a reader held open: a write open would now
        // succeed, so the regular-file check is what must reject it,
        // and nothing may be delivered to the reader. A dummy writer
        // is held too, so an empty read is WouldBlock rather than the
        // EOF a writer-less FIFO returns.
        let mut reader = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&fifo)
            .unwrap();
        let writer = fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&fifo)
            .unwrap();
        for append in [false, true] {
            let e = write_nofollow(&fifo, b"x", append).unwrap_err();
            assert!(
                e.to_string().contains("not a regular file"),
                "append={append}: {e}"
            );
        }
        let mut buf = [0u8; 1];
        assert_eq!(
            reader.read(&mut buf).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        drop(writer);
        drop(reader);
        // touch on a FIFO goes through write_nofollow: rejected, not blocked.
        let r = builtin_touch(&["pipe".to_string()], &root, &[]);
        assert_eq!(r.exit_code, 1);
        // Character device: rejected by the same check, both modes.
        for append in [false, true] {
            let e = write_nofollow(Path::new("/dev/null"), b"x", append).unwrap_err();
            assert!(
                e.to_string().contains("not a regular file"),
                "append={append}: {e}"
            );
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn secret_named_reads_denied_direct_and_via_alias_legit_allowed() {
        use std::os::unix::fs::symlink;
        let root = temp_root("secret-alias");
        fs::write(root.join(".env"), "FAKE_SECRET=value\n").unwrap();
        fs::write(root.join("prod.env"), "FAKE_SECRET=value\n").unwrap();
        fs::write(root.join(".ENV"), "FAKE_SECRET=value\n").unwrap();
        fs::write(root.join("legit.txt"), "hello legit\n").unwrap();
        fs::write(root.join("token.rs"), "pub struct Token;\n").unwrap();
        fs::write(root.join("id_rsa.pub"), "ssh-rsa AAAA public\n").unwrap();
        fs::write(root.join("key.pem"), "FAKE KEY\n").unwrap();
        fs::write(root.join("secrets.json"), "{}\n").unwrap();
        fs::create_dir_all(root.join("sub/.ssh")).unwrap();
        fs::write(root.join("sub/.ssh/id_rsa"), "FAKE KEY\n").unwrap();
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::write(root.join(".git/config"), "[remote]\n").unwrap();
        fs::write(root.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        symlink(".env", root.join("alias")).unwrap();
        symlink(".ENV", root.join("alias-upper")).unwrap();
        symlink("legit.txt", root.join("legit-alias")).unwrap();
        symlink("sub/.ssh", root.join("ssh-alias")).unwrap();

        // Direct secret names and innocuous aliases alike: denied,
        // no content, and the alias error does not name the target.
        for r in [
            builtin_cat(&[".env".to_string()], &[], &root),
            builtin_cat(&["alias".to_string()], &[], &root),
            builtin_cat(&["alias-upper".to_string()], &[], &root),
            builtin_cat(&["prod.env".to_string()], &[], &root),
            builtin_cat(&["sub/.ssh/id_rsa".to_string()], &[], &root),
            builtin_cat(&["ssh-alias/id_rsa".to_string()], &[], &root),
            builtin_cat(&[".git/config".to_string()], &[], &root),
            builtin_cat(&["key.pem".to_string()], &[], &root),
            builtin_cat(&["secrets.json".to_string()], &[], &root),
            builtin_grep(&["FAKE".to_string(), "alias".to_string()], &[], &root),
            builtin_grep(&["FAKE".to_string(), ".env".to_string()], &[], &root),
            builtin_wc(&["-c".to_string(), "alias".to_string()], &[], &root),
            builtin_awk(&["{print}".to_string(), "alias".to_string()], &[], &root),
            builtin_ls(&["alias".to_string()], &root),
            builtin_ls(&["-l".to_string(), ".env".to_string()], &root),
            builtin_ls(&["sub/.ssh".to_string()], &root),
        ] {
            assert_eq!(
                r.exit_code,
                1,
                "stderr: {}",
                String::from_utf8_lossy(&r.stderr)
            );
            assert!(r.stdout.is_empty());
            assert!(
                String::from_utf8_lossy(&r.stderr).contains("refusing to read secret path"),
                "{}",
                String::from_utf8_lossy(&r.stderr)
            );
        }
        let r = builtin_cat(&["alias".to_string()], &[], &root);
        assert!(!String::from_utf8_lossy(&r.stderr).contains(".env"));
        // No grep recursion: a directory argument errors, never scans.
        let r = builtin_grep(
            &["-r".to_string(), "FAKE".to_string(), ".".to_string()],
            &[],
            &root,
        );
        assert_ne!(r.exit_code, 0);
        assert!(r.stdout.is_empty());

        // Legit files and legit symlinks still read, including the
        // public half of a key pair and non-credential .git files.
        for (arg, expected) in [
            ("legit.txt", "hello legit\n"),
            ("legit-alias", "hello legit\n"),
            ("token.rs", "pub struct Token;\n"),
            ("id_rsa.pub", "ssh-rsa AAAA public\n"),
            (".git/HEAD", "ref: refs/heads/main\n"),
        ] {
            let r = builtin_cat(&[arg.to_string()], &[], &root);
            assert_eq!(
                r.exit_code,
                0,
                "{arg}: {}",
                String::from_utf8_lossy(&r.stderr)
            );
            assert_eq!(String::from_utf8_lossy(&r.stdout), expected);
        }
        // Listing names is allowed: a directory containing .env lists
        // (hidden without -a, named with -a); content stays denied.
        let r = builtin_ls(&[], &root);
        assert_eq!(r.exit_code, 0);
        assert!(String::from_utf8_lossy(&r.stdout).contains("legit.txt"));
        assert!(
            !String::from_utf8_lossy(&r.stdout)
                .lines()
                .any(|line| line == ".env")
        );
        let r = builtin_ls(&["-a".to_string()], &root);
        assert_eq!(r.exit_code, 0);
        assert!(
            String::from_utf8_lossy(&r.stdout)
                .lines()
                .any(|line| line == ".env")
        );
        // Rename laundering is denied source- and dest-side; the
        // secret stays put and no innocuous copy appears.
        for args in [
            vec!["alias", "stolen"],
            vec!["ssh-alias/id_rsa", "stolen"],
            vec![".git", "git2"],
            vec!["legit.txt", ".env"],
            vec!["legit.txt", "ssh-alias/id_rsa"],
        ] {
            let owned: Vec<String> = args.iter().map(|a| a.to_string()).collect();
            let r = builtin_mv(&owned, &root, &[]);
            assert_eq!(r.exit_code, 1, "{args:?}");
            assert!(
                String::from_utf8_lossy(&r.stderr).contains("refusing to move secret path"),
                "{args:?}: {}",
                String::from_utf8_lossy(&r.stderr)
            );
        }
        assert!(root.join(".env").exists());
        assert!(!root.join("stolen").exists());
        assert!(!root.join("git2").exists());
        let r = builtin_mv(
            &["legit.txt".to_string(), "renamed.txt".to_string()],
            &root,
            &[],
        );
        assert_eq!(r.exit_code, 0, "{}", String::from_utf8_lossy(&r.stderr));
        assert!(root.join("renamed.txt").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn secret_read_path_patterns() {
        let root = temp_root("secret-patterns");
        let canonical = fs::canonicalize(&root).unwrap();
        for rel in [
            ".env",
            ".env.local",
            "app.env",
            ".aws/credentials",
            ".gnupg/private-keys-v1.d/key",
            ".azure/accessTokens.json",
            ".kube/config",
            ".password-store/site.gpg",
            ".git/config",
            ".docker/config.json",
            ".config/gcloud/credentials.db",
            "id_ed25519",
            "cert.p12",
            ".netrc",
            ".npmrc",
            ".git-credentials",
            "credentials.yaml",
            "secret.json",
            "keychains/login.keychain-db",
        ] {
            assert!(is_secret_read_path(&canonical.join(rel), &root), "{rel}");
        }
        for rel in [
            "legit.txt",
            "notes.env.txt",
            "environment.md",
            "src/token.rs",
            "src/secret.rs",
            "id_ed25519.pub",
            ".git/HEAD",
            ".docker/other.json",
            ".config/app/settings.json",
            "secrets.md",
        ] {
            assert!(!is_secret_read_path(&canonical.join(rel), &root), "{rel}");
        }
        // Cwd root itself inside a secret directory: plain names deny.
        let ssh_root = canonical.join(".ssh");
        assert!(is_secret_read_path(&ssh_root.join("config"), &ssh_root));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn awk_and_yes_are_capped() {
        let root = temp_root("awk-yes-caps");
        let f = fs::File::create(root.join("big.txt")).unwrap();
        f.set_len(2 * MAX_BUILTIN_BYTES as u64).unwrap();
        drop(f);
        let r = builtin_awk(&["{print}".to_string(), "big.txt".to_string()], &[], &root);
        assert_eq!(r.exit_code, 1);
        assert!(r.stdout.is_empty());
        assert!(String::from_utf8_lossy(&r.stderr).contains("byte limit"));
        fs::write(root.join("rows.txt"), "a 1\nb 2\n").unwrap();
        let r = builtin_awk(
            &["{print $1}".to_string(), "rows.txt".to_string()],
            &[],
            &root,
        );
        assert_eq!(r.exit_code, 0, "{}", String::from_utf8_lossy(&r.stderr));
        assert_eq!(String::from_utf8_lossy(&r.stdout), "a\nb\n");

        let r = builtin_yes(&["x".repeat(20_000)]);
        assert_eq!(r.exit_code, 0);
        assert!(r.stdout.len() <= MAX_BUILTIN_BYTES);
        assert_eq!(r.stdout.len(), 52 * 20_001);
        let r = builtin_yes(&["x".repeat(MAX_BUILTIN_BYTES)]);
        assert_eq!(r.exit_code, 1);
        assert!(r.stdout.is_empty());
        let r = builtin_yes(&[]);
        assert_eq!(r.stdout, b"y\n".repeat(100));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn wc_and_grep_scan_cap_exact_excess_and_total_across_files() {
        use std::io::{Seek, SeekFrom, Write};
        // Sparse file of `len` bytes: "needle" on the first line, then
        // zero-filled lines of 512 KiB (under grep's line cap), so the
        // scan cap — not the line/output caps — is what trips.
        fn sparse_lined(path: &Path, len: u64) {
            let mut f = fs::File::create(path).unwrap();
            f.set_len(len).unwrap();
            f.write_all(b"needle\n").unwrap();
            let chunk = 512 * 1024u64;
            let mut pos = chunk - 1;
            while pos < len {
                f.seek(SeekFrom::Start(pos)).unwrap();
                f.write_all(b"\n").unwrap();
                pos += chunk;
            }
        }
        let root = temp_root("scan-cap");
        let chunk = 512 * 1024u64;

        // Exactly at the cap: allowed for both.
        sparse_lined(&root.join("big.txt"), MAX_SCAN_BYTES as u64);
        let r = builtin_grep(&["needle".to_string(), "big.txt".to_string()], &[], &root);
        assert_eq!(r.exit_code, 0, "{}", String::from_utf8_lossy(&r.stderr));
        assert_eq!(String::from_utf8_lossy(&r.stdout), "needle\n");
        let r = builtin_wc(&["-c".to_string(), "big.txt".to_string()], &[], &root);
        assert_eq!(r.exit_code, 0, "{}", String::from_utf8_lossy(&r.stderr));
        assert!(
            String::from_utf8_lossy(&r.stdout).contains(&MAX_SCAN_BYTES.to_string()),
            "{}",
            String::from_utf8_lossy(&r.stdout)
        );

        // One chunk past the cap: non-zero, scan-limit error; grep
        // keeps the match already emitted, wc emits no count line.
        {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .open(root.join("big.txt"))
                .unwrap();
            f.set_len(MAX_SCAN_BYTES as u64 + chunk).unwrap();
            f.seek(SeekFrom::Start(MAX_SCAN_BYTES as u64 + chunk - 1))
                .unwrap();
            f.write_all(b"\n").unwrap();
        }
        let r = builtin_grep(&["needle".to_string(), "big.txt".to_string()], &[], &root);
        assert_eq!(r.exit_code, 2);
        assert_eq!(String::from_utf8_lossy(&r.stdout), "needle\n");
        assert!(
            String::from_utf8_lossy(&r.stderr).contains("scan exceeds"),
            "{}",
            String::from_utf8_lossy(&r.stderr)
        );
        let r = builtin_wc(&["-c".to_string(), "big.txt".to_string()], &[], &root);
        assert_eq!(r.exit_code, 1);
        assert!(r.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&r.stderr).contains("scan exceeds"),
            "{}",
            String::from_utf8_lossy(&r.stderr)
        );

        // Total across files: each 40 MiB input is under the cap, the
        // pair is over it, so the second scan must trip the cap.
        sparse_lined(&root.join("mid.txt"), 40 * 1024 * 1024);
        let r = builtin_grep(
            &[
                "needle".to_string(),
                "mid.txt".to_string(),
                "mid.txt".to_string(),
            ],
            &[],
            &root,
        );
        assert_eq!(r.exit_code, 2);
        assert_eq!(
            String::from_utf8_lossy(&r.stdout)
                .matches("mid.txt:needle")
                .count(),
            2
        );
        assert!(
            String::from_utf8_lossy(&r.stderr).contains("scan exceeds"),
            "{}",
            String::from_utf8_lossy(&r.stderr)
        );
        let r = builtin_wc(
            &[
                "-c".to_string(),
                "mid.txt".to_string(),
                "mid.txt".to_string(),
            ],
            &[],
            &root,
        );
        assert_eq!(r.exit_code, 1);
        // First file's count line only; no partial count for the second.
        assert_eq!(String::from_utf8_lossy(&r.stdout).lines().count(), 1);
        assert!(
            String::from_utf8_lossy(&r.stdout).contains("41943040"),
            "{}",
            String::from_utf8_lossy(&r.stdout)
        );
        assert!(
            String::from_utf8_lossy(&r.stderr).contains("scan exceeds"),
            "{}",
            String::from_utf8_lossy(&r.stderr)
        );

        // Stdin over the cap: non-zero for both.
        let big_stdin = vec![b'x'; MAX_SCAN_BYTES + 1];
        let r = builtin_grep(&["needle".to_string()], &big_stdin, &root);
        assert_eq!(r.exit_code, 2);
        let r = builtin_wc(&["-c".to_string()], &big_stdin, &root);
        assert_eq!(r.exit_code, 1);
        assert!(r.stdout.is_empty());
        fs::remove_dir_all(root).unwrap();
    }
}
