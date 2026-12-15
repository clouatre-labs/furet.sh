// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Integration tests for the `furet` binary.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_furet"))
}

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/scan")
}

fn empty_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("furet-test-empty-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create empty dir");
    dir
}

#[test]
fn scan_happy_path_finds_expected_findings() {
    // Arrange: fixture tree with one positive per rule.
    // Act: scan it.
    let out = bin()
        .arg("scan")
        .arg(fixtures_dir().to_str().unwrap())
        .output()
        .expect("run furet scan");

    // Assert: exit 0 (no Issue findings), findings include both rules.
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("hygiene/oversize-file"));
    assert!(stdout.contains("hygiene/generated-file"));
    assert!(stdout.contains("big.txt"));
    assert!(stdout.contains("app.min.js"));
    // Negatives: no findings on the clean fixtures.
    assert!(!stdout.contains("small.txt"));
    assert!(!stdout.contains("app.js"));
}

#[test]
fn scan_empty_dir_exits_zero_with_zero_findings() {
    // Arrange: an empty directory.
    let dir = empty_dir();
    // Act: scan it.
    let out = bin()
        .arg("scan")
        .arg(&dir)
        .output()
        .expect("run furet scan");
    // Assert: exit 0, zero findings in summary.
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("0 finding(s)"), "stdout: {stdout}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rules_list_includes_all_rules_with_severity_and_override() {
    // Arrange: the binary.
    // Act: list rules.
    let out = bin().args(["rules", "list"]).output().expect("run furet");
    // Assert: exit 0; output covers every rule family, severity, override status.
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    for id in [
        "hygiene/oversize-file",
        "hygiene/generated-file",
        "wf/missing-permission",
        "wf/pull-request-target",
        "wf/cron-window",
        "wf/env-mismatch",
        "sec/hardcoded-secret",
        "parse/fail-open-cast",
        "parse/unknown-to-permissive",
        "num/percent-bounds",
        "num/constant-order-of-magnitude",
    ] {
        assert!(stdout.contains(id), "rules list missing {id}");
    }
    assert!(stdout.contains("severity: issue"));
    assert!(stdout.contains("severity: warning"));
    assert!(stdout.contains("override: explicit policy override required to disable"));
    assert!(stdout.contains("override: disallowable via policy"));
}

#[test]
fn scan_exit_code_one_when_fail_on_severity_present() {
    // Arrange: fixture tree containing a Suggestion (oversize-file).
    // Act: scan with --fail-on suggestion.
    let out = bin()
        .args([
            "scan",
            fixtures_dir().to_str().unwrap(),
            "--fail-on",
            "suggestion",
        ])
        .output()
        .expect("run furet scan");
    // Assert: exit 1.
    assert_eq!(out.status.code(), Some(1));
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
fn review_base_alone_diffs_base_dot_dot_dot_head() {
    // Arrange: repo on `feat` with a committed secret; working tree clean.
    let dir = git_repo_with_branch_secret();
    // Act: README-style invocation, no positional reference.
    let out = bin()
        .args(["review", "--base", "main", "--no-model"])
        .current_dir(&dir)
        .output()
        .expect("run furet review");
    // Assert: the committed branch change is reviewed and fails the gate.
    assert_eq!(
        out.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("sec/hardcoded-secret"), "stdout: {stdout}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_base_equal_head_yields_clean_exit_zero() {
    // Arrange: repo on `feat`; explicit empty range via base == reference.
    let dir = git_repo_with_branch_secret();
    // Act: review feat against itself.
    let out = bin()
        .args(["review", "--base", "feat", "feat", "--no-model"])
        .current_dir(&dir)
        .output()
        .expect("run furet review");
    // Assert: empty range is clean, not an error.
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("0 finding(s)"), "stdout: {stdout}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_output_json_is_valid_json_without_prefix_or_suffix() {
    // Arrange: repo on `feat` with a committed secret.
    let dir = git_repo_with_branch_secret();
    // Act: review with --output json.
    let out = bin()
        .args(["review", "--base", "main", "--no-model", "--output", "json"])
        .current_dir(&dir)
        .output()
        .expect("run furet review --output json");
    // Assert: exit 1, stdout parses cleanly as JSON with gate metadata and no extra lines.
    assert_eq!(
        out.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("invalid JSON: {e}\n{stdout}"));
    assert_eq!(parsed["schema"], "furet.report/v1");
    assert_eq!(parsed["layer"], "deterministic");
    assert_eq!(parsed["verdict"], "approve");
    assert_eq!(parsed["risk_area"], "none");
    assert!(parsed.get("needs_human").is_none());
    // Layer 1 outcome (issue #101): keyless run surfaces as skipped.
    assert_eq!(parsed["layer1"]["status"], "skipped");
    assert_eq!(parsed["layer1"]["rejected_drops"], 0);
    assert_eq!(parsed["summary"]["total"], 1);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scan_output_json_and_sarif_emit_valid_stdout() {
    // Happy path: --output json produces a valid furet.report/v1 JSON envelope on stdout.
    let json_out = bin()
        .args(["scan", fixtures_dir().to_str().unwrap(), "--output", "json"])
        .output()
        .expect("run furet scan --output json");
    assert_eq!(
        json_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let json_stdout = String::from_utf8_lossy(&json_out.stdout);
    let parsed_json: serde_json::Value = serde_json::from_str(&json_stdout)
        .unwrap_or_else(|e| panic!("invalid JSON: {e}\n{json_stdout}"));
    assert_eq!(parsed_json["schema"], "furet.report/v1");
    assert!(parsed_json.get("risk_area").is_none());
    assert!(parsed_json["summary"]["total"].as_u64().unwrap() >= 2);

    // Edge case: --output sarif produces valid SARIF 2.1.0 on stdout (and no extra lines).
    let sarif_out = bin()
        .args([
            "scan",
            fixtures_dir().to_str().unwrap(),
            "--output",
            "sarif",
        ])
        .output()
        .expect("run furet scan --output sarif");
    assert_eq!(
        sarif_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&sarif_out.stderr)
    );
    let sarif_stdout = String::from_utf8_lossy(&sarif_out.stdout);
    let parsed_sarif: serde_json::Value = serde_json::from_str(&sarif_stdout)
        .unwrap_or_else(|e| panic!("invalid SARIF: {e}\n{sarif_stdout}"));
    assert_eq!(parsed_sarif["version"], "2.1.0");
    assert!(
        !parsed_sarif["runs"][0]["results"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn review_output_sarif_is_valid_json_without_prefix_or_suffix() {
    // Arrange: repo on `feat` with a committed secret.
    let dir = git_repo_with_branch_secret();
    // Act: review with --output sarif.
    let out = bin()
        .args([
            "review",
            "--base",
            "main",
            "--no-model",
            "--output",
            "sarif",
        ])
        .current_dir(&dir)
        .output()
        .expect("run furet review --output sarif");
    // Assert: exit 1, stdout parses cleanly as SARIF JSON with no extra lines.
    assert_eq!(
        out.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("invalid SARIF: {e}\n{stdout}"));
    assert_eq!(parsed["version"], "2.1.0");
    assert_eq!(
        parsed["runs"][0]["results"][0]["ruleId"],
        "sec/hardcoded-secret"
    );
    // Layer 1 outcome in the SARIF run property bag (issue #101).
    assert_eq!(parsed["runs"][0]["properties"]["layer1Status"], "skipped");
    assert_eq!(parsed["runs"][0]["properties"]["rejectedDrops"], 0);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_from_subdirectory_matches_root_invocation() {
    // Arrange: repo on `feat` with a committed secret at the root, plus a
    // repo-root furet.toml policy; invoke from a subdirectory.
    let dir = git_repo_with_branch_secret();
    fs::write(dir.join("furet.toml"), "[policy]\nversion = 1\n").unwrap();
    fs::create_dir_all(dir.join("deep/nested")).unwrap();
    // Act: same review from the subdirectory (issue #99: root resolution).
    let out = bin()
        .args(["review", "--base", "main", "--no-model", "--output", "json"])
        .current_dir(dir.join("deep/nested"))
        .output()
        .expect("run furet review from subdir");
    // Assert: identical verdict to the root invocation — the finding is
    // found, the repo-root policy resolves, exit 1.
    assert_eq!(
        out.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("invalid JSON: {e}\n{stdout}"));
    assert_eq!(parsed["summary"]["total"], 1);
    assert_eq!(parsed["findings"][0]["rule_id"], "sec/hardcoded-secret");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_staged_reads_index_content_not_working_tree() {
    // Arrange: stage a secret, then revert the file in the working tree so
    // only the index holds the secret (issue #99 staged-content bug).
    let dir = git_repo_with_branch_secret();
    let secret = "api_key = \"0123456789abcdef0123456789abc123\"\n";
    fs::write(dir.join("staged.py"), secret).unwrap();
    let git = |args: &[&str]| {
        Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(args)
            .output()
            .expect("run git")
    };
    assert!(git(&["add", "staged.py"]).status.success());
    fs::write(dir.join("staged.py"), "clean = true\n").unwrap();
    // Act: review only the staged diff.
    let out = bin()
        .args(["review", "--staged", "--no-model"])
        .current_dir(&dir)
        .output()
        .expect("run furet review --staged");
    // Assert: the staged (index) content is what was reviewed.
    assert_eq!(
        out.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("sec/hardcoded-secret"), "stdout: {stdout}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_rejects_base_starting_with_dash_before_any_git_invocation() {
    // Arrange: a repo and a `--base` value shaped like an option.
    let dir = git_repo_with_branch_secret();
    // Act
    let out = bin()
        .args(["review", "--base=-main", "--no-model"])
        .current_dir(&dir)
        .output()
        .expect("run furet review --base -...");
    // Assert: usage error (exit 2) with our validation message, not a git error.
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--base must be a ref"), "stderr: {stderr}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_outside_a_git_repo_exits_two_not_one() {
    // Arrange: a plain temp directory, no git repo.
    let dir = std::env::temp_dir().join(format!("furet-norepo-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    // Act
    let out = bin()
        .args(["review", "--no-model"])
        .current_dir(&dir)
        .output()
        .expect("run furet review outside a repo");
    // Assert: fail-closed targeting is an environment error (exit 2).
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("not inside a git repository"),
        "stderr: {stderr}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scan_inside_a_repo_skips_gitignored_files_and_keeps_tracked_ones() {
    // Arrange: a git repo with an untracked file and a gitignored file,
    // each containing a secret.
    let dir = std::env::temp_dir().join(format!("furet-gitignore-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let git = |args: &[&str]| {
        Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(args)
            .output()
            .expect("run git")
    };
    assert!(git(&["init", "-b", "main"]).status.success());
    fs::write(dir.join(".gitignore"), "ignored.py\n").unwrap();
    fs::write(
        dir.join("tracked.py"),
        "api_key = \"0123456789abcdef0123456789abc123\"\n",
    )
    .unwrap();
    fs::write(
        dir.join("ignored.py"),
        "api_key = \"0123456789abcdef0123456789abc456\"\n",
    )
    .unwrap();
    // Act: scan the repo.
    let out = bin()
        .args(["scan", dir.to_str().unwrap(), "--output", "json"])
        .output()
        .expect("run furet scan");
    // Assert: the tracked file is scanned; the gitignored file is not.
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("invalid JSON: {e}\n{stdout}"));
    let files: Vec<&str> = parsed["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["file"].as_str().unwrap())
        .collect();
    assert!(
        files.iter().all(|f| f.ends_with("tracked.py")),
        "files: {files:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_diff_mode_reports_only_added_lines_not_context_lines() {
    // Arrange: base has a secret far from any later edit; the branch only
    // appends clean lines near the end (issue #102: added-lines-only).
    let dir = std::env::temp_dir().join(format!("furet-context-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join(".no-hooks")).unwrap();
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
    ] {
        assert!(git(args).status.success(), "git {args:?} failed");
    }
    // Base: secret on line 1, then 20 clean lines.
    let mut body = String::from("api_key = \"0123456789abcdef0123456789abc000\"\n");
    for i in 1..=20 {
        body.push_str(&format!("clean_{i} = {i}\n"));
    }
    fs::write(dir.join("code.py"), &body).unwrap();
    assert!(git(&["add", "-A"]).status.success());
    assert!(
        git(&["commit", "--no-gpg-sign", "-m", "base"])
            .status
            .success()
    );
    // Branch: append one clean line (hunk only touches the tail).
    fs::write(dir.join("code.py"), format!("{body}clean_21 = 21\n")).unwrap();
    assert!(git(&["add", "-A"]).status.success());
    assert!(
        git(&["commit", "--no-gpg-sign", "-m", "feat"])
            .status
            .success()
    );
    // Act
    let out = bin()
        .args(["review", "--base", "main", "--no-model"])
        .current_dir(&dir)
        .output()
        .expect("run furet review");
    // Assert: the untouched (context) secret does not fail the diff review.
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let _ = fs::remove_dir_all(&dir);
}
