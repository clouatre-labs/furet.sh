// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Helpers shared by the `furet` binary integration tests.

// Each test crate uses a subset of the helpers.
#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

/// Secret-shaped line flagged by `sec/hardcoded-secret`.
pub const SECRET_LINE: &str = "api_key = \"0123456789abcdef0123456789abcdef\"\n";

/// Unique temp dir per invocation, mirroring the tree's idiom
/// (pid + nanos suffix, parallel-safe).
pub fn unique_temp_dir(prefix: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "{prefix}-{}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

pub fn bin() -> Command {
    // Isolate from the developer's real state journal (issue #219):
    // spawns log under target/tmp. Explicit .env calls on the returned
    // Command still win (last-call-wins).
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_furet"));
    cmd.env("XDG_STATE_HOME", env!("CARGO_TARGET_TMPDIR"));
    cmd
}

/// Run `furet` with `args` in `dir`.
pub fn furet(dir: impl AsRef<Path>, args: &[&str]) -> Output {
    let out = bin().args(args).current_dir(dir).output();
    out.expect("run furet")
}

/// Parse a `--output json|sarif` report, showing the raw text on failure.
pub fn json(stdout: &str) -> serde_json::Value {
    serde_json::from_str(stdout).unwrap_or_else(|e| panic!("invalid JSON: {e}\n{stdout}"))
}

/// Run git in `dir`, asserting success.
pub fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .expect("run git");
    assert!(out.status.success(), "git {args:?} failed");
}

/// Create an empty temp git repo (branch `main`, hooks disabled) with one
/// empty base commit so diffs have a HEAD to compare against.
pub fn fresh_git_repo() -> PathBuf {
    let dir = unique_temp_dir("furet-test-repo");
    fs::create_dir_all(dir.join(".no-hooks")).expect("create repo dir");
    for args in [
        ["init", "-b", "main"].as_slice(),
        &["config", "user.email", "t@t"],
        &["config", "user.name", "t"],
        &["config", "core.hookspath", ".no-hooks"],
        &["add", "-A"],
        &["commit", "--no-gpg-sign", "-m", "base", "--allow-empty"],
    ] {
        git(&dir, args);
    }
    dir
}

/// Write `content` to `path` in `dir` and stage everything.
pub fn stage_file(dir: &Path, path: &str, content: impl AsRef<[u8]>) {
    let file = dir.join(path);
    fs::create_dir_all(file.parent().unwrap()).expect("create parent dir");
    fs::write(file, content).expect("write file");
    git(dir, &["add", "-A"]);
}

/// [`stage_file`], then commit it.
pub fn commit_file(dir: &Path, path: &str, content: impl AsRef<[u8]>) {
    stage_file(dir, path, content);
    git(
        dir,
        &["commit", "--no-gpg-sign", "-m", "change", "--allow-empty"],
    );
}

/// Create a temp git repo with a `main` branch (one clean commit) and a
/// `feat` branch carrying one committed file. Returns the repo dir.
pub fn git_repo_with_branch_file(path: &str, content: &str) -> PathBuf {
    let dir = fresh_git_repo();
    git(&dir, &["checkout", "-b", "feat"]);
    commit_file(&dir, path, content);
    dir
}

/// [`git_repo_with_branch_file`] with one committed secret file.
pub fn git_repo_with_branch_secret() -> PathBuf {
    git_repo_with_branch_file("secret.py", SECRET_LINE)
}
