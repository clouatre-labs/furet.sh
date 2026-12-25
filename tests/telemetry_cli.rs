// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Integration tests for the `furet review` JSONL run log (issue #203).

mod common;

use common::{bin, git_repo_with_branch_secret};
use std::fs;
use std::path::PathBuf;

/// Unique temp state dir for telemetry tests.
fn state_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "furet-test-state-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    dir
}

#[test]
fn review_appends_one_jsonl_row_to_the_state_log() {
    // Arrange: a branch with a committed secret; a temp XDG state dir;
    // pinned credentials and --no-model so the skip reason is stable.
    let dir = git_repo_with_branch_secret();
    let state = state_dir("review-row");
    // Act
    let out = bin()
        .args(["review", "--base", "main", "--no-model"])
        .env("CLOUDFLARE_API_TOKEN", "t")
        .env("CLOUDFLARE_ACCOUNT_ID", "a")
        .env("XDG_STATE_HOME", &state)
        .current_dir(&dir)
        .output()
        .expect("run furet review");
    // Assert: the gate failed and exactly one parseable row landed in
    // the state log with the run's facts.
    assert_eq!(out.status.code(), Some(1));
    let log_dir = state.join("furet");
    let mut entries = fs::read_dir(&log_dir).expect("state log dir");
    let entry = entries.next().expect("one log file").expect("log entry");
    assert!(entries.next().is_none(), "exactly one log file");
    assert!(entry.file_name().to_string_lossy().ends_with(".jsonl"));
    let content = fs::read_to_string(entry.path()).expect("read log");
    let lines: Vec<&str> = content.lines().collect();
    assert_eq!(lines.len(), 1, "exactly one row: {content}");
    let row: serde_json::Value = serde_json::from_str(lines[0]).expect("parse row");
    assert!(row["timestamp"].is_string());
    assert!(row["ts"].is_u64());
    assert!(row["repo"].is_null(), "fresh test repo has no origin");
    assert_eq!(row["base"], "main");
    assert_eq!(row["exit_code"], 1);
    assert_eq!(row["decision_layer"], "skipped");
    assert_eq!(row["decision_layer_reason"], "--no-model");
    assert!(row["findings"]["issue"].as_u64().unwrap() >= 1);
    assert!(row["version"].is_string());
    assert!(
        row["duration_ms"].is_u64(),
        "duration_ms must be a non-negative integer"
    );
    assert_eq!(row["fail_on"], "issue");
    // Gate verdict and outcome class (issue #216): the secret fires but no
    // built-in risk route claims `sec`, so the verdict is `approve` with the
    // normal finding-gate exit 1.
    assert_eq!(row["verdict"], "approve");
    assert_eq!(row["exit_class"], "gate");
    // The row must carry the binary's own version; correlate against
    // --version instead of pinning a literal that every release bump
    // would invalidate (found by the 0.5.2 bump PR CI).
    let version_out = bin()
        .args(["--version"])
        .current_dir(&dir)
        .output()
        .expect("run furet --version");
    let binary_version = String::from_utf8_lossy(&version_out.stdout)
        .trim()
        .rsplit(' ')
        .next()
        .expect("version token")
        .to_string();
    assert_eq!(row["version"], binary_version);
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&state);
}

#[test]
fn review_with_failing_state_log_keeps_output_identical() {
    // Arrange: two identical repos; one logs to a writable state dir,
    // the other to a path that cannot be created (parent is a file).
    let repo_ok = git_repo_with_branch_secret();
    let repo_failing = git_repo_with_branch_secret();
    let good = state_dir("review-ok");
    let blocker = state_dir("review-blocker");
    fs::write(&blocker, "x").expect("write blocker file");
    let bad = blocker.join("furet");
    let run = |repo: &PathBuf, state: &PathBuf| {
        bin()
            .args(["review", "--base", "main", "--no-model"])
            .env("CLOUDFLARE_API_TOKEN", "t")
            .env("CLOUDFLARE_ACCOUNT_ID", "a")
            .env("XDG_STATE_HOME", state)
            .current_dir(repo)
            .output()
            .expect("run furet review")
    };
    // Act
    let ok = run(&repo_ok, &good);
    let failing = run(&repo_failing, &bad);
    // Assert: logging failure leaves stdout, stderr and the exit code
    // byte-identical to a run with a working state log.
    assert_eq!(ok.status.code(), Some(1));
    assert_eq!(failing.status.code(), ok.status.code());
    assert_eq!(failing.stdout, ok.stdout);
    assert_eq!(failing.stderr, ok.stderr);
    assert!(
        fs::read_dir(good.join("furet")).is_ok(),
        "ok run logged a row"
    );
    let _ = fs::remove_dir_all(&repo_ok);
    let _ = fs::remove_dir_all(&repo_failing);
    let _ = fs::remove_dir_all(&good);
    let _ = fs::remove_dir_all(&blocker);
}

#[test]
fn usage_rejection_row_records_usage_class_and_no_verdict() {
    // Arrange: a repo like the row test, but invoked with an option-like
    // `--base` value in the clap-permitted equals form (issue #99 guard,
    // issue #216 row class; mirrors tests/cli/exit_contract.rs:62).
    let dir = git_repo_with_branch_secret();
    let state = state_dir("usage-row");
    // Act
    let out = bin()
        .args(["review", "--base=-x"])
        .env("XDG_STATE_HOME", &state)
        .current_dir(&dir)
        .output()
        .expect("run furet review --base -x");
    // Assert: exit 2 and one row with the usage class, no verdict.
    assert_eq!(out.status.code(), Some(2));
    let log_dir = state.join("furet");
    let mut entries = fs::read_dir(&log_dir).expect("state log dir");
    let entry = entries.next().expect("one log file").expect("log entry");
    assert!(entries.next().is_none(), "exactly one log file");
    let content = fs::read_to_string(entry.path()).expect("read log");
    let lines: Vec<&str> = content.lines().collect();
    assert_eq!(lines.len(), 1, "exactly one row: {content}");
    let row: serde_json::Value = serde_json::from_str(lines[0]).expect("parse row");
    assert_eq!(row["exit_code"], 2);
    assert_eq!(row["exit_class"], "usage");
    assert_eq!(row["verdict"], "none");
    assert_eq!(row["decision_layer"], "skipped");
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&state);
}
