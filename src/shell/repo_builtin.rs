//! `repo` builtin implemented with the `git` CLI so it works without the
//! monorepo's gix-backed repository module.

use crate::shell::builtins::{BuiltinResult, confined_path, is_protected};
use crate::shell::process::{CommandOptions, outcome_from_command_result, run_command};
use std::fs;
use std::path::Path;
use std::path::PathBuf;

struct GitOutput {
    success: bool,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

/// `git` must come from `allowHostExecutables["git"]` — like every other
/// external executable, this builtin may never resolve it from PATH.
/// All spawns go through `process::run_command` so the timeout and output cap
/// apply uniformly (no second, unguarded spawn path).
fn run_git(git: &str, cwd: &Path, args: &[&str]) -> Result<GitOutput, String> {
    let result = run_command(CommandOptions {
        program: git.to_string(),
        args: Some(args.iter().map(|s| (*s).to_string()).collect()),
        cwd: Some(cwd.to_string_lossy().into_owned()),
        env: None,
        input: None,
        timeout_ms: None,
        cleanup_timeout_ms: None,
        limits: None,
    })?;
    let (stdout, stderr, code) = outcome_from_command_result(result);
    Ok(GitOutput {
        success: code == 0,
        stdout,
        stderr,
    })
}

fn ok(stdout: Vec<u8>) -> BuiltinResult {
    BuiltinResult {
        exit_code: 0,
        stdout,
        stderr: Vec::new(),
    }
}

fn fail(message: String) -> BuiltinResult {
    BuiltinResult {
        exit_code: 1,
        stdout: Vec::new(),
        stderr: message.into_bytes(),
    }
}

/// Same exit code convention as a denied external command (126).
fn denied(message: &str) -> BuiltinResult {
    BuiltinResult {
        exit_code: 126,
        stdout: Vec::new(),
        stderr: message.as_bytes().to_vec(),
    }
}

pub fn builtin_repo(
    args: &[String],
    cwd: &Path,
    git_executable: Option<&str>,
    protected: &[PathBuf],
) -> BuiltinResult {
    if args.is_empty() {
        let help = b"Usage: repo <subcommand> [args...]\n\
Subcommands:\n  \
status           Show status of repository at cwd\n  \
init [path]      Initialize a new repository\n  \
head             Show current HEAD commit ID\n  \
is-repo [path]   Check if path is a git repository\n  \
is-bare          Check if repository is bare\n";
        return ok(help.to_vec());
    }

    let Some(git) = git_executable else {
        return denied("git: host executable not allowed (missing from allowHostExecutables)\n");
    };

    let subcmd = args[0].as_str();
    let subargs = &args[1..];

    match subcmd {
        "status" => match run_git(git, cwd, &["rev-parse", "--absolute-git-dir"]) {
            Ok(out) if out.success => {
                let git_dir = String::from_utf8_lossy(&out.stdout).trim().to_string();
                let mut text = format!("git_dir: {}\n", git_dir);

                if let Ok(out) = run_git(git, cwd, &["rev-parse", "--show-toplevel"]) {
                    if out.success {
                        let work_dir = String::from_utf8_lossy(&out.stdout).trim().to_string();
                        text.push_str(&format!("work_dir: {}\n", work_dir));
                    }
                }
                if let Ok(out) = run_git(git, cwd, &["status", "--porcelain"]) {
                    let is_empty = out.stdout.is_empty();
                    text.push_str(&format!("is_empty: {}\n", is_empty));
                }
                if let Ok(out) = run_git(git, cwd, &["rev-parse", "HEAD"]) {
                    if out.success {
                        let head = String::from_utf8_lossy(&out.stdout).trim().to_string();
                        text.push_str(&format!("head: {}\n", head));
                    }
                }

                ok(text.into_bytes())
            }
            Ok(out) => fail(format!(
                "repo status error: {}\n",
                String::from_utf8_lossy(&out.stderr)
            )),
            Err(e) => fail(format!("repo status error: {}\n", e)),
        },
        "init" => {
            let target = match subargs.first() {
                None => fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf()),
                Some(p) => match confined_path(cwd, p) {
                    Ok(path) => path,
                    Err(e) => return fail(format!("repo init: {e}\n")),
                },
            };
            // Protected check before `git init` writes anything: init
            // creates `.git/` in the target, so a protected target (or
            // an ancestor of one, or a symlink resolving to one) must
            // refuse here, not after git has run.
            if is_protected(&target, protected) {
                return fail(format!(
                    "repo init: refusing to modify protected path {}\n",
                    target.display()
                ));
            }
            let target_str = target.to_string_lossy().to_string();

            match run_git(git, cwd, &["init", "--initial-branch=main", &target_str]) {
                Ok(out) if out.success => ok(
                    format!("Initialized repository at {}\n", target_str).into_bytes(),
                ),
                Ok(out) => fail(format!(
                    "repo init error: {}\n",
                    String::from_utf8_lossy(&out.stderr)
                )),
                Err(e) => fail(format!("repo init error: {}\n", e)),
            }
        }
        "head" => match run_git(git, cwd, &["rev-parse", "HEAD"]) {
            Ok(out) if out.success => {
                ok(format!("{}\n", String::from_utf8_lossy(&out.stdout).trim()).into_bytes())
            }
            Ok(out) => fail(format!(
                "repo head error: {}\n",
                String::from_utf8_lossy(&out.stderr)
            )),
            Err(e) => fail(format!("repo head error: {}\n", e)),
        },
        "is-repo" => {
            let target = match subargs.first() {
                None => cwd.to_path_buf(),
                Some(p) => match confined_path(cwd, p) {
                    Ok(path) => path,
                    Err(e) => return fail(format!("repo is-repo: {e}\n")),
                },
            };
            let result = run_git(git, &target, &["rev-parse", "--is-inside-work-tree"]);
            let is_repo = matches!(result, Ok(ref out) if out.success);
            ok(format!("{}\n", is_repo).into_bytes())
        }
        "is-bare" => match run_git(git, cwd, &["rev-parse", "--is-bare-repository"]) {
            Ok(out) if out.success => {
                ok(format!("{}\n", String::from_utf8_lossy(&out.stdout).trim()).into_bytes())
            }
            Ok(out) => fail(format!(
                "repo error: {}\n",
                String::from_utf8_lossy(&out.stderr)
            )),
            Err(e) => fail(format!("repo error: {}\n", e)),
        },
        unknown => fail(format!("Unknown subcommand 'repo {}'\n", unknown)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("shell-repo-{}-{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn init(args: &[&str], cwd: &Path, git: Option<&str>, protected: &[PathBuf]) -> BuiltinResult {
        let owned: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        builtin_repo(&owned, cwd, git, protected)
    }

    #[test]
    fn repo_init_refuses_protected_before_git_runs() {
        let root = temp_dir("init-protected");
        let protected_dir = root.join("shell");
        fs::create_dir_all(protected_dir.join("rules")).unwrap();
        let protected = vec![fs::canonicalize(&protected_dir).unwrap()];
        // A nonexistent git proves the refusal happens before any
        // spawn: a git error would mean the check came too late.
        let git = Some("/nonexistent-git-for-test");
        for args in [
            vec!["init", "shell"],
            vec!["init", "shell/rules"],
            // Ancestor of a protected path: init at the root would
            // write .git/ around the protected tree.
            vec!["init"],
            vec!["init", "."],
        ] {
            let r = init(&args, &root, git, &protected);
            assert_eq!(r.exit_code, 1, "{args:?}");
            assert!(
                String::from_utf8_lossy(&r.stderr).contains("refusing to modify protected path"),
                "{args:?}: {}",
                String::from_utf8_lossy(&r.stderr)
            );
        }
        assert!(!protected_dir.join(".git").exists());
        assert!(!root.join(".git").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn repo_init_refuses_symlink_to_protected() {
        use std::os::unix::fs::symlink;
        let root = temp_dir("init-protected-link");
        let protected_dir = root.join("shell");
        fs::create_dir_all(&protected_dir).unwrap();
        symlink("shell", root.join("alias")).unwrap();
        let protected = vec![fs::canonicalize(&protected_dir).unwrap()];
        let r = init(
            &["init", "alias"],
            &root,
            Some("/nonexistent-git-for-test"),
            &protected,
        );
        assert_eq!(r.exit_code, 1);
        assert!(String::from_utf8_lossy(&r.stderr).contains("protected"));
        assert!(!protected_dir.join(".git").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn repo_init_unprotected_still_works() {
        if !Path::new("/usr/bin/git").exists() {
            return;
        }
        let root = temp_dir("init-allowed");
        let protected_dir = root.join("shell");
        fs::create_dir_all(&protected_dir).unwrap();
        let protected = vec![fs::canonicalize(&protected_dir).unwrap()];
        // Sibling of the protected tree: allowed. (Init at the root
        // itself is refused above as a protected ancestor, so the
        // allowed shape is a fresh subdirectory.)
        fs::create_dir_all(root.join("fresh")).unwrap();
        let r = init(&["init", "fresh"], &root, Some("/usr/bin/git"), &protected);
        assert_eq!(r.exit_code, 0, "{}", String::from_utf8_lossy(&r.stderr));
        assert!(root.join("fresh/.git").is_dir());
        let _ = fs::remove_dir_all(&root);
    }
}
