// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Integration tests for `furet review` acceptance tracking
//! (furet-suppress.toml).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_furet"))
}

/// Secret-shaped line flagged by `sec/hardcoded-secret` (never suppressible).
const SECRET_LINE: &str = "api_key = \"0123456789abcdef0123456789abcdef\"\n";

/// Workflow flagged once by `wf/pull-request-target` (suppressible).
const PRT_WORKFLOW: &str = "name: prt\non:\n  pull_request_target:\njobs:\n  build:\n    runs-on: ubuntu-26.04-arm\n    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n        with:\n          ref: refs/pull/123/head\n      - run: make test\n";
const PRT_PATH: &str = ".github/workflows/prt.yml";

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .expect("run git");
    assert!(out.status.success(), "git {args:?} failed");
}

/// Write `content` to `path` in `dir` and commit it.
fn commit_file(dir: &Path, path: &str, content: &str) {
    let file = dir.join(path);
    fs::create_dir_all(file.parent().unwrap()).expect("create parent dir");
    fs::write(file, content).expect("write file");
    git(dir, &["add", "-A"]);
    git(
        dir,
        &["commit", "--no-gpg-sign", "-m", "change", "--allow-empty"],
    );
}

fn review(dir: &Path, extra: &[&str]) -> std::process::Output {
    bin()
        .args(["review", "--base", "main", "--no-model"])
        .args(extra)
        .current_dir(dir)
        .output()
        .expect("run furet review")
}

/// Create a temp git repo with a `main` branch (one clean commit) and a
/// `feat` branch carrying one committed secret file. Returns the repo dir.
fn git_repo_with_branch_secret() -> PathBuf {
    git_repo_with_branch_file("secret.py", SECRET_LINE)
}

/// Create a temp git repo with a `main` branch (one clean commit) and a
/// `feat` branch carrying one committed file. Returns the repo dir.
fn git_repo_with_branch_file(path: &str, content: &str) -> PathBuf {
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
    for args in [
        ["init", "-b", "main"].as_slice(),
        &["config", "user.email", "t@t"],
        &["config", "user.name", "t"],
        &["config", "core.hookspath", ".no-hooks"],
        &["add", "-A"],
        &["commit", "--no-gpg-sign", "-m", "base", "--allow-empty"],
        &["checkout", "-b", "feat"],
    ] {
        git(&dir, args);
    }
    commit_file(&dir, path, content);
    dir
}

#[test]
fn review_record_then_rerun_suppresses_and_reports_meta() {
    // Arrange: repo on `feat` with a committed pull_request_target
    // workflow (a suppressible rule); no suppress file yet.
    let dir = git_repo_with_branch_file(PRT_PATH, PRT_WORKFLOW);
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
    // Arrange: record the workflow finding, then shift its line by adding
    // lines above it and committing the shift.
    let dir = git_repo_with_branch_file(PRT_PATH, PRT_WORKFLOW);
    let out = review(&dir, &["--record"]);
    assert_eq!(out.status.code(), Some(1));
    commit_file(&dir, PRT_PATH, &format!("# added\n# lines\n{PRT_WORKFLOW}"));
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

#[test]
fn review_sarif_reports_suppressed_count_in_run_properties() {
    // Arrange: record the workflow finding.
    let dir = git_repo_with_branch_file(PRT_PATH, PRT_WORKFLOW);
    assert_eq!(review(&dir, &["--record"]).status.code(), Some(1));
    // Act: re-run with SARIF output (the GitHub Action's format).
    let out = review(&dir, &["--output", "sarif"]);
    // Assert: no results, but the run properties carry the count.
    assert_eq!(out.status.code(), Some(0));
    let sarif: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid SARIF");
    let run = &sarif["runs"][0];
    assert_eq!(run["results"].as_array().map(Vec::len), Some(0));
    assert_eq!(run["properties"]["suppressed"], 1);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_record_refuses_secret_and_same_prefix_swap_stays_reported() {
    // Arrange: repo on `feat` with a committed secret.
    let dir = git_repo_with_branch_secret();
    // Act: try to record it, then swap in a different same-prefix,
    // same-length secret (identical redacted message).
    let recorded = review(&dir, &["--record"]);
    commit_file(
        &dir,
        "secret.py",
        "api_key = \"0123999999999999999999999999ffff\"\n",
    );
    let out = review(&dir, &["--output", "json"]);
    // Assert: the refusal names the fix, nothing was recorded, and the
    // swapped secret still fails the gate.
    assert_eq!(recorded.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&recorded.stderr);
    assert!(
        stderr.contains("refusing to record 1 sec/hardcoded-secret finding(s)")
            && stderr.contains("remove the secret and rotate it"),
        "stderr: {stderr}"
    );
    let file = fs::read_to_string(dir.join("furet-suppress.toml")).unwrap_or_default();
    assert!(!file.contains("fingerprint"), "file: {file}");
    assert_eq!(out.status.code(), Some(1));
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    assert_eq!(parsed["summary"]["total"], 1);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_ignores_hand_written_secret_suppression_with_note() {
    // Arrange: a suppress entry hand-written for the current secret finding.
    let dir = git_repo_with_branch_secret();
    let first: serde_json::Value =
        serde_json::from_slice(&review(&dir, &["--output", "json"]).stdout).expect("valid JSON");
    let f = &first["findings"][0];
    let fp = furet_cli::suppress::fingerprint(
        f["rule_id"].as_str().unwrap(),
        f["file"].as_str().unwrap(),
        u32::try_from(f["line"].as_u64().unwrap()).unwrap(),
        f["message"].as_str().unwrap(),
    );
    fs::write(
        dir.join("furet-suppress.toml"),
        format!("[[findings]]\nfingerprint = \"{fp}\"\n"),
    )
    .unwrap();
    // Act
    let out = review(&dir, &["--output", "sarif"]);
    // Assert: the entry is ignored with a stderr note; the gate still fails.
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("ignored 1 suppression(s) in furet-suppress.toml for sec/hardcoded-secret"),
        "stderr: {stderr}"
    );
    let sarif: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid SARIF");
    assert_eq!(
        sarif["runs"][0]["results"].as_array().map(Vec::len),
        Some(1)
    );
    assert!(sarif["runs"][0]["properties"].get("suppressed").is_none());
    let _ = fs::remove_dir_all(&dir);
}
