// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Integration tests for `furet review` acceptance tracking
//! (furet-suppress.toml).

mod common;

use common::{
    bin, commit_file, furet, git_repo_with_branch_file, git_repo_with_branch_secret, json,
};
use std::fs;
use std::path::Path;

/// Workflow flagged once by `wf/pull-request-target` (suppressible).
const PRT_WORKFLOW: &str = "name: prt\non:\n  pull_request_target:\njobs:\n  build:\n    runs-on: ubuntu-26.04-arm\n    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n        with:\n          ref: refs/pull/123/head\n      - run: make test\n";
const PRT_PATH: &str = ".github/workflows/prt.yml";

fn review(dir: &Path, extra: &[&str]) -> std::process::Output {
    bin()
        .args(["review", "--base", "main", "--no-model"])
        .args(extra)
        .current_dir(dir)
        .output()
        .expect("run furet review")
}

#[test]
fn review_record_then_rerun_suppresses_and_reports_meta() {
    // Arrange: repo on `feat` with a committed pull_request_target
    // workflow (a suppressible rule); no suppress file yet.
    let dir = git_repo_with_branch_file(PRT_PATH, PRT_WORKFLOW);
    // Act: record the finding, honoring the gate (exit stays 1).
    let out = furet(
        &dir,
        &["review", "--base", "main", "--no-model", "--record"],
    );
    // Assert: gate still fails on record mode; the file was written.
    assert_eq!(out.status.code(), Some(1));
    let file =
        String::from_utf8_lossy(&fs::read(dir.join("furet-suppress.toml")).unwrap()).to_string();
    assert!(file.contains("[[findings]]"), "file: {file}");
    // Act: re-run with JSON output; the accepted finding is now suppressed.
    let out = furet(
        &dir,
        &["review", "--base", "main", "--no-model", "--output", "json"],
    );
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
    let parsed = json(&stdout);
    assert_eq!(parsed["suppressed"], 1);
    assert_eq!(parsed["summary"]["total"], 0);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn unknown_suppress_key_warns_once_on_review_and_scan() {
    // Arrange: a list under a key furet does not read.
    let dir = git_repo_with_branch_file("a.txt", "a\n");
    for args in [
        &["review", "--base", "main", "--no-model"][..],
        &["review", "--base", "main", "--no-model", "--record"],
        &["scan", "."],
    ] {
        fs::write(dir.join("furet-suppress.toml"), "files = [\"a.txt\"]\n").unwrap();
        // Act
        let out = furet(&dir, args);
        // Assert: one warning, exit code unchanged.
        let stderr = String::from_utf8_lossy(&out.stderr);
        let warning = "unknown top-level key \"files\" in furet-suppress.toml; ignored";
        assert_eq!(stderr.matches(warning).count(), 1, "{args:?}: {stderr}");
        assert_eq!(out.status.code(), Some(0), "{args:?}: {stderr}");
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn known_suppress_keys_do_not_warn() {
    // Arrange
    let dir = git_repo_with_branch_file("a.txt", "a\n");
    let entry = "[[findings]]\nfingerprint = \"0123456789abcdef\"\n";
    fs::write(dir.join("furet-suppress.toml"), entry).unwrap();
    // Act
    let out = furet(&dir, &["review", "--base", "main", "--no-model"]);
    // Assert
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("unknown"), "stderr: {stderr}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_corrupt_suppress_file_fails_loudly_with_exit_two() {
    // Arrange: repo with a corrupt furet-suppress.toml.
    let dir = git_repo_with_branch_secret();
    fs::write(dir.join("furet-suppress.toml"), "not [ valid toml").unwrap();
    // Act: review normally.
    let out = furet(&dir, &["review", "--base", "main", "--no-model"]);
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
    commit_file(&dir, PRT_PATH, format!("# added\n# lines\n{PRT_WORKFLOW}"));
    // Act: re-run the same committed-range review.
    let out = furet(
        &dir,
        &["review", "--base", "main", "--no-model", "--output", "json"],
    );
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
    let parsed = json(&stdout);
    assert!(parsed.get("suppressed").is_none());
    assert_eq!(parsed["summary"]["total"], 1);
    let _ = fs::remove_dir_all(&dir);
}

const STALE_ENTRY: &str = "[[findings]]\nfingerprint = \"0123456789abcdef\"\n";

#[test]
fn scan_honors_acceptance_and_passes_fail_on_issue() {
    // Arrange: record the workflow finding, then scan the whole repo.
    let dir = git_repo_with_branch_file(PRT_PATH, PRT_WORKFLOW);
    assert_eq!(review(&dir, &["--record"]).status.code(), Some(1));
    // Act: whole-tree scan gated on issue severity.
    let out = furet(&dir, &["scan", "--fail-on", "issue", "."]);
    // Assert: the accepted finding no longer fails the gate; footer on stderr.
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
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scan_partial_tree_honors_acceptance_without_stale_check() {
    // Arrange: repo with one recorded (accepted) finding; scan with --exclude.
    let dir = git_repo_with_branch_file(PRT_PATH, PRT_WORKFLOW);
    assert_eq!(review(&dir, &["--record"]).status.code(), Some(1));
    // Act: partial-tree scan gated on issue severity.
    let out = furet(
        &dir,
        &["scan", "--exclude", "fixtures", "--fail-on", "issue", "."],
    );
    // Assert: gate passes and no stale check runs.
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
    assert!(!stderr.contains("stale suppression"), "stderr: {stderr}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scan_of_a_subdirectory_honors_acceptance_without_stale_check() {
    // Arrange: repo with one recorded (accepted) workflow finding.
    let dir = git_repo_with_branch_file(PRT_PATH, PRT_WORKFLOW);
    assert_eq!(review(&dir, &["--record"]).status.code(), Some(1));
    // Act
    let out = furet(&dir, &["scan", "--fail-on", "issue", ".github"]);
    // Assert: the fingerprint matches, as in a root scan (#343).
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "stderr: {stderr}");
    assert!(
        stderr.contains("1 finding(s) suppressed (furet-suppress.toml)"),
        "stderr: {stderr}"
    );
    assert!(!stderr.contains("stale suppression"), "stderr: {stderr}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scan_corrupt_suppress_file_fails_loudly_with_exit_two() {
    // Arrange: repo with a corrupt furet-suppress.toml.
    let dir = git_repo_with_branch_secret();
    fs::write(dir.join("furet-suppress.toml"), "not [ valid toml").unwrap();
    // Act: scan normally.
    let out = furet(&dir, &["scan", "."]);
    // Assert: fail closed, matching review's contract.
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("corrupt suppress file"), "stderr: {stderr}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scan_reports_stale_entry_alongside_accepted_finding_and_passes_gate() {
    // Arrange: record the workflow finding, then append one stale entry
    // matching no finding.
    let dir = git_repo_with_branch_file(PRT_PATH, PRT_WORKFLOW);
    assert_eq!(review(&dir, &["--record"]).status.code(), Some(1));
    let mut file =
        String::from_utf8_lossy(&fs::read(dir.join("furet-suppress.toml")).unwrap()).to_string();
    file.push('\n');
    file.push_str(STALE_ENTRY);
    fs::write(dir.join("furet-suppress.toml"), file).unwrap();
    // Act: whole-tree scan gated on issue severity.
    let out = furet(&dir, &["scan", "--fail-on", "issue", "."]);
    // Assert: stale warning still reported (computed on unfiltered
    // findings); gate passes.
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("1 stale suppression(s) in furet-suppress.toml"),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains("1 finding(s) suppressed (furet-suppress.toml)"),
        "stderr: {stderr}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scan_whole_tree_reports_stale_suppression_without_changing_exit_code() {
    // Arrange: baseline exit code without a suppress file, then add one
    // entry matching no finding.
    let dir = git_repo_with_branch_secret();
    let baseline = furet(&dir, &["scan", "."]);
    fs::write(dir.join("furet-suppress.toml"), STALE_ENTRY).unwrap();
    // Act: scan the repo root with no --exclude.
    let out = furet(&dir, &["scan", "."]);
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
    let out = furet(&dir, &["scan", "--exclude", "fixtures", "."]);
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
    // Act: re-run with SARIF output (the Code Scanning upload format).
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

/// Oversize-file-shaped file (401 lines, over the 400-line threshold).
const BIG_PATH: &str = "src/big.py";

fn oversize_file(lines: usize) -> String {
    (0..lines)
        .map(|i| format!("def f{i}(): return {i}\n"))
        .collect()
}

#[test]
fn review_record_then_grow_keeps_oversize_file_suppressed() {
    // Arrange: repo with a committed oversize file (issue #265); record
    // its acceptance.
    let dir = git_repo_with_branch_file(BIG_PATH, &oversize_file(401));
    // Record succeeds (Suggestion severity does not fail the gate).
    let out = furet(
        &dir,
        &["review", "--base", "main", "--no-model", "--record"],
    );
    assert!(out.status.success());
    assert!(dir.join("furet-suppress.toml").exists(), "no suppress file");
    // Act: append one line and commit; the fingerprint must stay stable.
    commit_file(&dir, BIG_PATH, oversize_file(402));
    let out = furet(
        &dir,
        &["review", "--base", "main", "--no-model", "--output", "json"],
    );
    // Assert: the finding stays suppressed and the gate passes.
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed = json(&stdout);
    assert_eq!(parsed["suppressed"], 1);
    assert_eq!(parsed["summary"]["total"], 0);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn oversize_file_message_is_constant_and_count_lands_in_remediation() {
    // Arrange: repo with a committed oversize file.
    let dir = git_repo_with_branch_file(BIG_PATH, &oversize_file(401));
    // Act: review with JSON output.
    let out = furet(
        &dir,
        &["review", "--base", "main", "--no-model", "--output", "json"],
    );
    // Assert: the message embeds no runtime count; remediation carries it.
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed = json(&stdout);
    let finding = &parsed["findings"][0];
    assert_eq!(finding["rule_id"], "hygiene/oversize-file");
    let message = finding["message"].as_str().unwrap();
    assert!(!message.contains("401"), "message: {message}");
    let remediation = finding["remediation"].as_str().unwrap();
    assert!(remediation.contains("401"), "remediation: {remediation}");
    let _ = fs::remove_dir_all(&dir);
}
