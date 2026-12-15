// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Integration tests for per-rule timing and the `--verbose` flag.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_furet"))
}

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/scan")
}

/// Create a temp git repo with a `main` branch (one clean commit) and a
/// `feat` branch carrying one committed secret file. Returns the repo dir.
fn git_repo_with_branch_secret() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "furet-test-repo-{}-{}",
        std::process::id(),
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
fn review_output_json_includes_timing_fields() {
    // Arrange: repo on `feat` with a committed secret.
    let dir = git_repo_with_branch_secret();
    // Act: review with --output json.
    let out = bin()
        .args(["review", "--base", "main", "--no-model", "--output", "json"])
        .current_dir(&dir)
        .output()
        .expect("run furet review --output json");
    // Assert: timing is present, numeric, and non-negative per rule and total.
    assert_eq!(out.status.code(), Some(1));
    let parsed: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&out.stdout)).expect("valid JSON");
    let timing = parsed.get("timing").expect("timing field present");
    let duration = timing["duration_ms"].as_f64().expect("numeric duration_ms");
    assert!(duration >= 0.0);
    let rules_ms = timing["rules_ms"].as_object().expect("rules_ms object");
    assert!(!rules_ms.is_empty());
    assert!(
        rules_ms
            .values()
            .all(|v| v.as_f64().is_some_and(|ms| ms >= 0.0)),
        "all per-rule timings numeric and >= 0"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scan_output_json_includes_timing_fields() {
    // Arrange: fixture tree with known findings.
    // Act: scan with --output json.
    let out = bin()
        .args(["scan", fixtures_dir().to_str().unwrap(), "--output", "json"])
        .output()
        .expect("run furet scan --output json");
    // Assert: timing is present, numeric, and non-negative per rule and total.
    assert_eq!(out.status.code(), Some(0));
    let parsed: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&out.stdout)).expect("valid JSON");
    let timing = parsed.get("timing").expect("timing field present");
    assert!(timing["duration_ms"].as_f64().is_some_and(|ms| ms >= 0.0));
    assert!(
        !timing["rules_ms"]
            .as_object()
            .expect("rules_ms object")
            .is_empty()
    );
}

#[test]
fn default_run_emits_no_timing_lines_on_stderr() {
    // Arrange: fixture tree; no --verbose flag.
    // Act: default scan (text output).
    let out = bin()
        .args(["scan", fixtures_dir().to_str().unwrap()])
        .output()
        .expect("run furet scan");
    // Assert: stderr carries no timing summary (byte-compatible diagnostics only).
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("ms"), "stderr: {stderr}");
    assert!(!stderr.contains("rule(s)"), "stderr: {stderr}");
}

#[test]
fn verbose_emits_timing_summary_to_stderr_without_altering_stdout_json() {
    // Arrange: fixture tree; --verbose with --output json.
    // Act: scan with --verbose.
    let out = bin()
        .args([
            "scan",
            fixtures_dir().to_str().unwrap(),
            "--verbose",
            "--output",
            "json",
        ])
        .output()
        .expect("run furet scan --verbose");
    // Assert: stderr summary has rule count, files scanned, and duration;
    // stdout stays a single valid JSON document.
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("rule(s)"), "stderr: {stderr}");
    assert!(stderr.contains("file(s)"), "stderr: {stderr}");
    assert!(stderr.contains("ms"), "stderr: {stderr}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("invalid JSON: {e}\n{stdout}"));
    assert_eq!(parsed["schema"], "furet.report/v1");
}
