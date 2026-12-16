//! `vmax task-git`: the Git steps of a V-max Server task run. V-max Server runs this inside the
//! person's sandbox, never on the server itself, because a repository's own settings (hooks,
//! `core.fsmonitor`, filters) can make Git run commands. Output is one JSON object on stdout;
//! errors go to stderr with exit code 2.

use anyhow::{anyhow, bail, Context, Result};
use clap::Subcommand;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Where workspaces are inside a sandbox.
const WORK: &str = "/work";
/// Must match `server::runner::TASKS_DIR`.
const TASKS_DIR: &str = ".vmax-tasks";
/// Most diff text returned.
const MAX_DIFF: usize = 4 << 20;

#[derive(Subcommand, Clone, Debug)]
pub enum Op {
    /// Make the task's own copy of the project: a Git worktree on a new branch
    Prepare {
        #[arg(long)]
        project: String,
        #[arg(long)]
        id: String,
        #[arg(long)]
        branch: String,
    },
    /// Commit what the agent left uncommitted and describe the branch
    Finish {
        #[arg(long)]
        id: String,
        #[arg(long)]
        base: String,
        #[arg(long)]
        message: String,
    },
    /// The task's changes as a unified diff
    Diff {
        #[arg(long)]
        project: String,
        #[arg(long)]
        branch: String,
        #[arg(long)]
        base: String,
    },
    /// Remove the task's copy (the branch stays unless --delete-branch)
    Remove {
        #[arg(long)]
        project: String,
        #[arg(long)]
        id: String,
        #[arg(long)]
        branch: String,
        #[arg(long)]
        delete_branch: bool,
    },
}

pub fn run(op: &Op) -> i32 {
    match op_json(op, Path::new(WORK)) {
        Ok(v) => {
            println!("{v}");
            0
        }
        Err(e) => {
            eprintln!("{e:#}");
            2
        }
    }
}

fn name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with(['.', '-'])
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/'))
        && !s.contains("..")
        && !s.contains("//")
}

fn sha_ok(s: &str) -> bool {
    (7..=64).contains(&s.len()) && s.chars().all(|c| c.is_ascii_hexdigit())
}

fn git(dir: &Path, args: &[&str]) -> Result<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .context("running git (is it installed in the sandbox?)")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!(
            "git {}: {}",
            args.first().unwrap_or(&""),
            err.trim().lines().last().unwrap_or("failed")
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn worktree(work: &Path, id: &str) -> PathBuf {
    work.join(TASKS_DIR).join(id)
}

fn op_json(op: &Op, work: &Path) -> Result<Value> {
    match op {
        Op::Prepare {
            project,
            id,
            branch,
        } => {
            if !name_ok(project) || project.contains('/') || !name_ok(id) || id.contains('/') {
                bail!("bad project or task name");
            }
            if !name_ok(branch) {
                bail!("bad branch name");
            }
            let repo = work.join(project);
            if !repo.is_dir() {
                bail!("the project folder {project} doesn't exist");
            }
            let top = git(&repo, &["rev-parse", "--show-toplevel"])
                .map_err(|_| anyhow!("{project} isn't a Git repository: tasks work on a branch of one (run `git init` and commit first)"))?;
            if Path::new(top.trim()) != repo {
                bail!("{project} is inside another Git repository; tasks need a project that is a repository of its own");
            }
            let base = git(&repo, &["rev-parse", "--verify", "HEAD^{commit}"])
                .map_err(|_| anyhow!("{project} has no commits yet: commit something first, so the task has a starting point"))?
                .trim()
                .to_string();
            let base_branch = git(&repo, &["symbolic-ref", "--quiet", "--short", "HEAD"])
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let wt = worktree(work, id);
            if wt.join(".git").exists() {
                // A follow-up: the copy is still there.
                let head = git(&wt, &["rev-parse", "HEAD"])?.trim().to_string();
                return Ok(
                    json!({"base": base, "base_branch": base_branch, "head": head, "existing": true}),
                );
            }
            std::fs::create_dir_all(work.join(TASKS_DIR))?;
            let wt_s = wt.to_string_lossy().to_string();
            git(&repo, &["worktree", "add", "-b", branch, &wt_s, &base])?;
            Ok(json!({"base": base, "base_branch": base_branch, "head": base, "existing": false}))
        }
        Op::Finish { id, base, message } => {
            if !name_ok(id) || id.contains('/') || !sha_ok(base) {
                bail!("bad task or commit");
            }
            let wt = worktree(work, id);
            if !wt.join(".git").exists() {
                bail!("the task's copy of the project is gone");
            }
            git(&wt, &["add", "-A"])?;
            let staged = !Command::new("git")
                .arg("-C")
                .arg(&wt)
                .args(["diff", "--cached", "--quiet"])
                .status()?
                .success();
            if staged {
                let mut c = Command::new("git");
                c.arg("-C").arg(&wt);
                // Commits need an author even when the person's Git settings name none.
                if git(&wt, &["config", "user.email"]).is_err() {
                    let who = std::env::var("USER").unwrap_or_else(|_| "vmax".into());
                    c.args([
                        "-c",
                        &format!("user.name={who}"),
                        "-c",
                        &format!("user.email={who}@vmax.local"),
                    ]);
                }
                let msg: String = message.chars().take(2000).collect();
                let st = c
                    .args(["commit", "--no-verify", "-q", "-m", &msg])
                    .env("GIT_TERMINAL_PROMPT", "0")
                    .status()?;
                if !st.success() {
                    bail!("committing the task's changes failed");
                }
            }
            let head = git(&wt, &["rev-parse", "HEAD"])?.trim().to_string();
            let range = format!("{base}..{head}");
            let commits: i64 = git(&wt, &["rev-list", "--count", &range])?
                .trim()
                .parse()
                .unwrap_or(0);
            let (files, added, removed) = numstat(&git(&wt, &["diff", "--numstat", base, &head])?);
            Ok(json!({"head": head, "commits": commits, "files": files,
                      "insertions": added, "deletions": removed, "committed_leftovers": staged}))
        }
        Op::Diff {
            project,
            branch,
            base,
        } => {
            if !name_ok(project) || project.contains('/') || !name_ok(branch) || !sha_ok(base) {
                bail!("bad project, branch or commit");
            }
            let repo = work.join(project);
            let mut d = git(
                &repo,
                &["diff", "--no-color", "--no-ext-diff", base, branch],
            )?;
            let truncated = d.len() > MAX_DIFF;
            if truncated {
                let mut cut = MAX_DIFF;
                while !d.is_char_boundary(cut) {
                    cut -= 1;
                }
                d.truncate(cut);
            }
            Ok(json!({"diff": d, "truncated": truncated}))
        }
        Op::Remove {
            project,
            id,
            branch,
            delete_branch,
        } => {
            if !name_ok(project)
                || project.contains('/')
                || !name_ok(id)
                || id.contains('/')
                || !name_ok(branch)
            {
                bail!("bad project, task or branch");
            }
            let repo = work.join(project);
            let wt = worktree(work, id);
            let wt_s = wt.to_string_lossy().to_string();
            if repo.is_dir() {
                let _ = git(&repo, &["worktree", "remove", "--force", &wt_s]);
                let _ = git(&repo, &["worktree", "prune"]);
            }
            if wt.exists() {
                std::fs::remove_dir_all(&wt)?;
            }
            let mut branch_deleted = false;
            if *delete_branch && repo.is_dir() {
                branch_deleted = git(&repo, &["branch", "-D", branch]).is_ok();
            }
            Ok(json!({"removed": true, "branch_deleted": branch_deleted}))
        }
    }
}

/// Files changed, lines added and removed, from `git diff --numstat`.
fn numstat(s: &str) -> (Vec<Value>, i64, i64) {
    let (mut added, mut removed) = (0, 0);
    let mut files = vec![];
    for l in s.lines() {
        let mut it = l.splitn(3, '\t');
        let (Some(a), Some(r), Some(p)) = (it.next(), it.next(), it.next()) else {
            continue;
        };
        let a: Option<i64> = a.parse().ok();
        let r: Option<i64> = r.parse().ok();
        added += a.unwrap_or(0);
        removed += r.unwrap_or(0);
        if files.len() < 500 {
            files.push(json!({"path": p, "added": a, "removed": r, "binary": a.is_none()}));
        }
    }
    (files, added, removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sh(dir: &Path, args: &[&str]) {
        let ok = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["-c", "user.name=t", "-c", "user.email=t@t"])
            .args(args)
            .status()
            .unwrap()
            .success();
        assert!(ok, "git {args:?}");
    }

    #[test]
    fn a_task_branch_from_prepare_to_remove() {
        let tmp = tempfile::tempdir().unwrap();
        let work = tmp.path();
        let repo = work.join("app");
        std::fs::create_dir_all(&repo).unwrap();
        // Not a repository yet.
        let op = |o: Op| op_json(&o, work);
        let prep = || Op::Prepare {
            project: "app".into(),
            id: "t1".into(),
            branch: "vmax/task-t1".into(),
        };
        let e = op(prep()).unwrap_err().to_string();
        assert!(e.contains("isn't a Git repository"), "{e}");
        sh(&repo, &["init", "-q", "-b", "main"]);
        let e = op(prep()).unwrap_err().to_string();
        assert!(e.contains("no commits"), "{e}");
        std::fs::write(repo.join("a.txt"), "one\n").unwrap();
        sh(&repo, &["add", "."]);
        sh(&repo, &["commit", "-q", "-m", "first"]);
        let p = op(prep()).unwrap();
        assert_eq!(p["base_branch"], "main");
        assert_eq!(p["existing"], false);
        let base = p["base"].as_str().unwrap().to_string();
        let wt = work.join(TASKS_DIR).join("t1");
        // The agent edits and leaves it uncommitted.
        std::fs::write(wt.join("a.txt"), "one\ntwo\n").unwrap();
        std::fs::write(wt.join("b.txt"), "new\n").unwrap();
        let f = op(Op::Finish {
            id: "t1".into(),
            base: base.clone(),
            message: "Add b".into(),
        })
        .unwrap();
        assert_eq!(f["commits"], 1);
        assert_eq!(f["insertions"], 2);
        assert_eq!(f["files"].as_array().unwrap().len(), 2);
        assert_eq!(f["committed_leftovers"], true);
        // Again: a follow-up finds the copy.
        assert_eq!(op(prep()).unwrap()["existing"], true);
        let d = op(Op::Diff {
            project: "app".into(),
            branch: "vmax/task-t1".into(),
            base: base.clone(),
        })
        .unwrap();
        assert!(d["diff"].as_str().unwrap().contains("+two"));
        // The person's own checkout is untouched.
        assert_eq!(
            std::fs::read_to_string(repo.join("a.txt")).unwrap(),
            "one\n"
        );
        let r = op(Op::Remove {
            project: "app".into(),
            id: "t1".into(),
            branch: "vmax/task-t1".into(),
            delete_branch: true,
        })
        .unwrap();
        assert_eq!(r["branch_deleted"], true);
        assert!(!wt.exists());
    }

    #[test]
    fn names_are_checked() {
        assert!(name_ok("vmax/task-ab12"));
        assert!(!name_ok("../x"));
        assert!(!name_ok("-rf"));
        assert!(!name_ok(".git"));
        assert!(!name_ok("a b"));
        assert!(sha_ok("abcdef1"));
        assert!(!sha_ok("HEAD"));
        let (f, a, r) = numstat("3\t1\tsrc/a.rs\n-\t-\tlogo.png\n");
        assert_eq!((f.len(), a, r), (2, 3, 1));
        assert_eq!(f[1]["binary"], true);
    }
}
