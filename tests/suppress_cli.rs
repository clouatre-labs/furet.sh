// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Integration tests for `furet review` acceptance tracking
//! (furet-suppress.toml).

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_furet"))
}

/// Create a temp git repo with a `main` branch (one clean commit) and a
/// `feat` branch carrying one committed secret file. Returns the repo dir.
fn git_repo_with_branch_secret() -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "furet-test-repo-{}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join(".no-hooks")).expect("create repo dir");
    let git = |args: &[&str]| {
        Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(args)
            .output()
            .expect("run git")
    };
    for args in [
        ["init", "-b", "main"].as_slice(),
        &["config", "user.email", "t@t"],
        &["config", "user.name", "t"],
        &["config", "core.hookspath", ".no-hooks"],
        &["add", "-A"],
        &["commit", "--no-gpg-sign", "-m", "base", "--allow-empty"],
        &["checkout", "-b", "feat"],
    ] {
        assert!(git(args).status.success(), "git {args:?} failed");
    }
    fs::write(
        dir.join("secret.py"),
        "api_key = \"0123456789abcdef0123456789abcdef\"\n",
    )
    .expect("write secret");
    assert!(git(&["add", "-A"]).status.success());
    assert!(
        git(&["commit", "--no-gpg-sign", "-m", "feat", "--allow-empty"])
            .status
            .success()
    );
    dir
}

#[test]
fn review_record_then_rerun_suppresses_and_reports_meta() {
    // Arrange: repo on `feat` with a committed secret; no suppress file yet.
    let dir = git_repo_with_branch_secret();
    // Act: record the finding, honoring the gate (exit stays 1).
    let out = bin()
        .args(["review", "--base", "main", "--no-model", "--record"])
        .current_dir(&dir)
        .output()
        .expect("run furet review --record");
    // Assert: gate still fails on record mode; the file was written.
    assert_eq!(out.status.code(), Some(1));
    let file =
        String::from_utf8_lossy(&fs::read(dir.join("furet-suppress.toml")).unwrap()).to_string();
    assert!(file.contains("[[findings]]"), "file: {file}");
    // Act: re-run with JSON output; the accepted finding is now suppressed.
    let out = bin()
        .args(["review", "--base", "main", "--no-model", "--output", "json"])
        .current_dir(&dir)
        .output()
        .expect("re-run furet review");
    // Assert: exit 0, stderr footer present, JSON carries meta.suppressed.
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("1 finding(s) suppressed (furet-suppress.toml)"),
        "stderr: {stderr}"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("invalid JSON: {e}\n{stdout}"));
    assert_eq!(parsed["suppressed"], 1);
    assert_eq!(parsed["summary"]["total"], 0);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_corrupt_suppress_file_fails_loudly_with_exit_two() {
    // Arrange: repo with a corrupt furet-suppress.toml.
    let dir = git_repo_with_branch_secret();
    fs::write(dir.join("furet-suppress.toml"), "not [ valid toml").unwrap();
    // Act: review normally.
    let out = bin()
        .args(["review", "--base", "main", "--no-model"])
        .current_dir(&dir)
        .output()
        .expect("run furet review");
    // Assert: fail closed — environment error, clear message.
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("corrupt suppress file"), "stderr: {stderr}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_line_drift_invalidates_suppression_without_stale_warning() {
    // Arrange: record the secret finding, then shift its line by editing
    // lines above it and committing the shift.
    let dir = git_repo_with_branch_secret();
    let out = bin()
        .args(["review", "--base", "main", "--no-model", "--record"])
        .current_dir(&dir)
        .output()
        .expect("run furet review --record");
    assert_eq!(out.status.code(), Some(1));
    fs::write(
        dir.join("secret.py"),
        "# module docstring line\n# another added line\napi_key = \"0123456789abcdef0123456789abcdef\"\n",
    )
    .unwrap();
    let git = Command::new("git")
        .arg("-C")
        .arg(&dir)
        .args(["add", "-A"])
        .output()
        .expect("run git add");
    assert!(git.status.success());
    let git = Command::new("git")
        .arg("-C")
        .arg(&dir)
        .args(["commit", "--no-gpg-sign", "-m", "drift", "--allow-empty"])
        .output()
        .expect("run git commit");
    assert!(git.status.success());
    // Act: re-run the same committed-range review.
    let out = bin()
        .args(["review", "--base", "main", "--no-model", "--output", "json"])
        .current_dir(&dir)
        .output()
        .expect("re-run furet review");
    // Assert (inverted semantics, issue #100): the fingerprint is
    // line-inclusive, so the moved finding is NOT suppressed — the gate
    // fails again (fail closed). Review findings are diff-scoped, so it
    // never reports stale entries (issue #156).
    assert_eq!(
        out.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("stale suppression"), "stderr: {stderr}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("invalid JSON: {e}\n{stdout}"));
    assert!(parsed.get("suppressed").is_none());
    assert_eq!(parsed["summary"]["total"], 1);
    let _ = fs::remove_dir_all(&dir);
}

const STALE_ENTRY: &str = "[[findings]]\nfingerprint = \"0123456789abcdef\"\n";

#[test]
fn scan_whole_tree_reports_stale_suppression_without_changing_exit_code() {
    // Arrange: baseline exit code without a suppress file, then add one
    // entry matching no finding.
    let dir = git_repo_with_branch_secret();
    let baseline = bin()
        .args(["scan", "."])
        .current_dir(&dir)
        .output()
        .expect("run baseline furet scan");
    fs::write(dir.join("furet-suppress.toml"), STALE_ENTRY).unwrap();
    // Act: scan the repo root with no --exclude.
    let out = bin()
        .args(["scan", "."])
        .current_dir(&dir)
        .output()
        .expect("run furet scan");
    // Assert: stale warning on stderr; gate unchanged.
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("1 stale suppression(s) in furet-suppress.toml"),
        "stderr: {stderr}"
    );
    assert_eq!(out.status.code(), baseline.status.code());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scan_with_exclude_skips_stale_suppression_check() {
    // Arrange: repo with one stale suppress entry.
    let dir = git_repo_with_branch_secret();
    fs::write(dir.join("furet-suppress.toml"), STALE_ENTRY).unwrap();
    // Act: scan the repo root with an --exclude (partial tree).
    let out = bin()
        .args(["scan", "--exclude", "fixtures", "."])
        .current_dir(&dir)
        .output()
        .expect("run furet scan --exclude");
    // Assert: no stale warning.
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("stale suppression"), "stderr: {stderr}");
    let _ = fs::remove_dir_all(&dir);
}
