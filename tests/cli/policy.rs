// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Policy and risk-rule tests split from tests/cli.rs (issue #209).

use crate::common::{commit_file, fresh_git_repo, furet, git};
use std::fs;
use std::path::PathBuf;

/// Write a repo-root furet.toml with a [risk.money] rule (TOML shape per
/// the doc example at src/policy.rs) and return a repo whose `feat` branch
/// carries the triggering fixture.
fn money_risk_repo(verdict: &str, min_severity: &str) -> PathBuf {
    let dir = fresh_git_repo();
    git(&dir, &["checkout", "-b", "feat"]);
    // Fixture: `payment` in the path classifies the change as risk_area
    // "money" (src/decision.rs MONEY_TERMS). The added line matches the
    // parse/fail-open-cast rule (src/rules/parsing.rs: PARSE_CALL +
    // CAST_FALLBACK, no silent-default/?? pattern), which emits a
    // Severity::Suggestion finding on payment.ts:1.
    commit_file(
        &dir,
        "payment.ts",
        "const amount = parseInt(raw) as number unwrap_or(0);\n",
    );
    let toml = format!(
        "[policy]\nversion = 1\n\n[risk.money]\nverdict = \"{verdict}\"\nmin_severity = \"{min_severity}\"\n"
    );
    fs::write(dir.join("furet.toml"), toml).unwrap();
    dir
}

/// Repo with a staged workflow deploying to `staging`, at the root and
/// under `sub/`, and a `production`-only inventory written to `file`.
fn env_mismatch_repo(file: &str) -> PathBuf {
    let dir = fresh_git_repo();
    fs::write(
        dir.join(file),
        "[environments]\nprotected = [\"production\"]\n",
    )
    .unwrap();
    for wf in [".github/workflows", "sub/.github/workflows"] {
        fs::create_dir_all(dir.join(wf)).unwrap();
        let content = "jobs:\n  deploy:\n    environment: staging\n";
        fs::write(dir.join(wf).join("deploy.yml"), content).unwrap();
    }
    git(&dir, &["add", "-A"]);
    dir
}

#[test]
fn review_needs_human_risk_rule_forces_exit_one_at_every_fail_on_level() {
    // Fixture provenance: parse/fail-open-cast emits a Suggestion finding in
    // payment.ts (risk_area money via the path token "payment"); the rule
    // threshold (min_severity = "suggestion") is met, so the verdict-forced
    // exit contract (src/review.rs gate_exit) is exercised, not a severity
    // breach, at every --fail-on level (issue #205).
    for fail_on in ["info", "suggestion", "warning", "issue"] {
        // Arrange: money-area fixture + [risk.money] needs_human rule whose
        // threshold the Suggestion finding satisfies.
        let dir = money_risk_repo("needs_human", "suggestion");
        // Act: review once per --fail-on level.
        let out = furet(
            &dir,
            &[
                "review",
                "--base",
                "main",
                "--no-model",
                "--fail-on",
                fail_on,
            ],
        );
        // Assert: the needs_human verdict forces exit 1 regardless of
        // --fail-on, including the suggestion-only finding under
        // --fail-on issue (the issue's exact scenario).
        assert_eq!(
            out.status.code(),
            Some(1),
            "--fail-on {fail_on}: stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn review_request_changes_risk_rule_forces_exit_one_under_no_model() {
    // Fixture provenance: same payment.ts fixture (parse/fail-open-cast,
    // Severity::Suggestion, risk_area money); rule verdict request_changes
    // with min_severity met by the finding.
    // Arrange
    let dir = money_risk_repo("request_changes", "suggestion");
    // Act
    let out = furet(&dir, &["review", "--base", "main", "--no-model"]);
    // Assert: request_changes forces exit 1 through the review flow.
    assert_eq!(
        out.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_risk_rule_below_threshold_leaves_exit_zero() {
    // Edge case: rule min_severity "warning" sits above the only produced
    // severity (Suggestion), so the rule never fires; with --fail-on issue
    // there is also no severity breach, proving the threshold — not the
    // rule's presence — drives the verdict (issue #205).
    // Arrange
    let dir = money_risk_repo("needs_human", "warning");
    // Act
    let out = furet(
        &dir,
        &[
            "review",
            "--base",
            "main",
            "--no-model",
            "--fail-on",
            "issue",
        ],
    );
    // Assert
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn policy_validate_warns_on_bare_string_fail_on() {
    // Arrange: [gate] fail_on as a bare string instead of an array.
    let dir = fresh_git_repo();
    fs::write(dir.join("furet.toml"), "[gate]\nfail_on = \"issue\"\n").unwrap();
    // Act
    let out = furet(&dir, &["policy", "validate"]);
    // Assert: warning names the key; the run is not silently defaulted.
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("fail_on"), "stderr: {stderr}");
    assert!(stderr.contains("array"), "stderr: {stderr}");
    let _ = fs::remove_dir_all(&dir);
}

/// The key was removed in issue #295: a file that still sets it loads with
/// the unknown-key warning, and the effective config no longer shows it.
#[test]
fn policy_validate_warns_on_the_removed_needs_human_threshold() {
    // Arrange
    let dir = fresh_git_repo();
    fs::write(
        dir.join("furet.toml"),
        "[policy]\nversion = 1\n\n[gate]\nfail_on = [\"warning\"]\nneeds_human_threshold = 0.7\n",
    )
    .unwrap();
    // Act
    let out = furet(&dir, &["policy", "validate"]);
    // Assert
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "stderr: {stderr}");
    assert!(
        stderr.contains("unknown key \"needs_human_threshold\" in [gate]; ignored"),
        "stderr: {stderr}"
    );
    assert!(!stdout.contains("needs_human_threshold"), "{stdout}");
    assert!(stdout.contains("\"fail_on\": \"warning\""), "{stdout}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn policy_file_supplies_environments_to_review_and_scan() {
    // Arrange: inventory only in other.toml, or only in the repo-root furet.toml.
    let explicit = env_mismatch_repo("other.toml");
    let root = env_mismatch_repo("furet.toml");
    // Act: `review --policy other.toml`, and `scan sub` (issue #172).
    let review = furet(
        &explicit,
        &["review", "--staged", "--no-model", "--policy", "other.toml"],
    );
    let scan = furet(&root, &["scan", "sub"]);
    // Assert: each run takes policy and inventory from the same file.
    for out in [review, scan] {
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(1), "stdout: {stdout}");
        assert!(stdout.contains("wf/env-mismatch"), "stdout: {stdout}");
    }
    let _ = fs::remove_dir_all(&explicit);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn scan_reads_config_from_the_scanned_repo_not_the_current_one() {
    // Arrange: `scanned` sets a stricter gate, with a typo; `current` has no config (#342).
    let scanned = fresh_git_repo();
    let current = fresh_git_repo();
    fs::write(scanned.join("big.txt"), "line\n".repeat(450)).unwrap();
    fs::write(
        scanned.join("furet.toml"),
        "[gate]\nfail_on = [\"suggestion\"]\nbogus = 1\n",
    )
    .unwrap();
    let path = scanned.to_str().unwrap();
    // Act
    let gated = furet(&current, &["scan", path]);
    fs::write(scanned.join("furet-suppress.toml"), "not toml [").unwrap();
    let corrupt = furet(&current, &["scan", path]);
    // Assert: the scanned repo's gate, warnings, and suppress file all apply.
    let stderr = String::from_utf8_lossy(&gated.stderr);
    assert_eq!(gated.status.code(), Some(1), "stderr: {stderr}");
    assert!(stderr.contains("bogus"), "stderr: {stderr}");
    assert_eq!(corrupt.status.code(), Some(2));
    let _ = fs::remove_dir_all(&scanned);
    let _ = fs::remove_dir_all(&current);
}

#[test]
fn scan_outside_a_repo_reads_policy_from_the_scan_path() {
    // Arrange: a plain directory with its own gate, scanned from a repo.
    let current = fresh_git_repo();
    let plain = std::env::temp_dir().join(format!("furet-plain-{}", std::process::id()));
    fs::create_dir_all(&plain).unwrap();
    fs::write(plain.join("big.txt"), "line\n".repeat(450)).unwrap();
    fs::write(
        plain.join("furet.toml"),
        "[gate]\nfail_on = [\"suggestion\"]\n",
    )
    .unwrap();
    // Act
    let out = furet(&current, &["scan", plain.to_str().unwrap()]);
    // Assert
    assert_eq!(out.status.code(), Some(1));
    let _ = fs::remove_dir_all(&plain);
    let _ = fs::remove_dir_all(&current);
}

#[test]
fn invalid_environments_table_exits_two() {
    // Arrange: a wrong type and a typo, each of which used to disable the rule.
    let dir = fresh_git_repo();
    for bad in ["protected = \"production\"", "protectd = [\"production\"]"] {
        fs::write(dir.join("bad.toml"), format!("[environments]\n{bad}\n")).unwrap();
        // Act
        let out = furet(&dir, &["policy", "validate", "--policy", "bad.toml"]);
        // Assert: a policy error (exit 2) that points at the bad key.
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "stderr: {stderr}");
        assert!(stderr.contains("line 2"), "stderr: {stderr}");
    }
    let _ = fs::remove_dir_all(&dir);
}
