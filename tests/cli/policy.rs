// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Policy and risk-rule tests split from tests/cli.rs (issue #208).

use crate::common::{bin, commit_file, fresh_git_repo, git};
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
        let out = bin()
            .args([
                "review",
                "--base",
                "main",
                "--no-model",
                "--fail-on",
                fail_on,
            ])
            .current_dir(&dir)
            .output()
            .expect("run furet review --fail-on");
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
    let out = bin()
        .args(["review", "--base", "main", "--no-model"])
        .current_dir(&dir)
        .output()
        .expect("run furet review");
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
    let out = bin()
        .args([
            "review",
            "--base",
            "main",
            "--no-model",
            "--fail-on",
            "issue",
        ])
        .current_dir(&dir)
        .output()
        .expect("run furet review");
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
    let out = bin()
        .args(["policy", "validate"])
        .current_dir(&dir)
        .output()
        .expect("run furet policy validate");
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

#[test]
fn policy_file_supplies_environments_to_review_and_scan() {
    // Arrange: inventory only in other.toml, or only in the repo-root furet.toml.
    let explicit = env_mismatch_repo("other.toml");
    let root = env_mismatch_repo("furet.toml");
    // Act: `review --policy other.toml`, and `scan sub` (issue #172).
    let review = bin()
        .args(["review", "--staged", "--no-model", "--policy", "other.toml"])
        .current_dir(&explicit)
        .output()
        .expect("run furet review");
    let scan = bin()
        .args(["scan", "sub"])
        .current_dir(&root)
        .output()
        .expect("run furet scan");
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
fn invalid_environments_table_exits_two() {
    // Arrange: a wrong type and a typo, each of which used to disable the rule.
    let dir = fresh_git_repo();
    for bad in ["protected = \"production\"", "protectd = [\"production\"]"] {
        fs::write(dir.join("bad.toml"), format!("[environments]\n{bad}\n")).unwrap();
        // Act
        let out = bin()
            .args(["policy", "validate", "--policy", "bad.toml"])
            .current_dir(&dir)
            .output()
            .expect("run furet policy validate");
        // Assert: a policy error (exit 2) that points at the bad key.
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "stderr: {stderr}");
        assert!(stderr.contains("line 2"), "stderr: {stderr}");
    }
    let _ = fs::remove_dir_all(&dir);
}
