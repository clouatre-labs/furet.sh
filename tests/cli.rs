// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Integration tests for the `furet` binary.

mod common;

use common::{SECRET_LINE, bin, commit_file, fresh_git_repo, git, git_repo_with_branch_secret};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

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
fn rules_list_includes_all_rules_with_severity() {
    // Arrange: the binary.
    // Act: list rules.
    let out = bin().args(["rules", "list"]).output().expect("run furet");
    // Assert: exit 0; output covers every rule family and severity.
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
    assert!(!stdout.contains("override:"));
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

#[test]
fn review_header_names_the_reason_layer1_was_skipped() {
    // Arrange: a branch with a finding; credentials present so only the
    // flag explains the skip.
    let dir = git_repo_with_branch_secret();
    // Act
    let out = bin()
        .args(["review", "--base", "main", "--no-model"])
        .env("CLOUDFLARE_API_TOKEN", "t")
        .env("CLOUDFLARE_ACCOUNT_ID", "a")
        .current_dir(&dir)
        .output()
        .expect("run furet review");
    // Assert
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("decision layer: skipped (--no-model)"),
        "stdout: {stdout}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_header_says_no_findings_when_nothing_to_decide() {
    // Arrange: no change against the base, credentials present.
    let dir = git_repo_with_branch_secret();
    // Act
    let out = bin()
        .args(["review", "--base", "feat"])
        .env("CLOUDFLARE_API_TOKEN", "t")
        .env("CLOUDFLARE_ACCOUNT_ID", "a")
        .current_dir(&dir)
        .output()
        .expect("run furet review");
    // Assert: no network call is attempted and the reason is stated.
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("decision layer: skipped (no findings)"),
        "stdout: {stdout}"
    );
    let _ = fs::remove_dir_all(&dir);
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
fn review_base_with_reference_diffs_base_dot_dot_dot_reference() {
    // Arrange: repo on `feat` with a committed secret; working tree clean.
    let dir = git_repo_with_branch_secret();
    // Act: explicit range with the positional reference.
    let out = bin()
        .args(["review", "--base", "main", "feat", "--no-model"])
        .current_dir(&dir)
        .output()
        .expect("run furet review");
    // Assert: the range main...feat is reviewed and fails the gate.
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
fn review_reference_without_base_is_a_usage_error() {
    // Arrange: a clean tree where the ignored ref used to yield exit 0.
    let dir = git_repo_with_branch_secret();
    // Act
    let out = bin()
        .args(["review", "main", "--no-model"])
        .current_dir(&dir)
        .output()
        .expect("run furet review REFERENCE");
    // Assert: clap usage error (exit 2) naming the missing --base.
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--base <BASE>"), "stderr: {stderr}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_staged_with_base_or_reference_is_a_usage_error() {
    // Arrange: a repo; --staged would otherwise silently win.
    let dir = git_repo_with_branch_secret();
    for (args, named) in [
        (
            ["review", "--staged", "--base", "main"].as_slice(),
            "--base",
        ),
        (&["review", "--staged", "--base", "main", "feat"], "--base"),
        (&["review", "--staged", "feat"], "[REFERENCE]"),
    ] {
        // Act
        let out = bin()
            .args(args)
            .arg("--no-model")
            .current_dir(&dir)
            .output()
            .expect("run furet review --staged");
        // Assert: clap conflict error (exit 2) naming both arguments.
        assert_eq!(out.status.code(), Some(2), "args: {args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("'--staged' cannot be used with") && stderr.contains(named),
            "args: {args:?} stderr: {stderr}"
        );
    }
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
    git(&dir, &["add", "staged.py"]);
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
    git(&dir, &["init", "-b", "main"]);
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
    // Arrange: main ends with a secret on line 21; `feat` appends a second
    // secret on line 22, so the line-21 secret sits right next to the hunk
    // as unified-diff context (issue #102: added-lines-only; #187: a real
    // main...feat diff).
    let dir = fresh_git_repo();
    let mut body = String::new();
    for i in 1..=20 {
        body.push_str(&format!("clean_{i} = {i}\n"));
    }
    body.push_str(SECRET_LINE);
    commit_file(&dir, "code.py", &body);
    git(&dir, &["checkout", "-b", "feat"]);
    commit_file(&dir, "code.py", &format!("{body}{SECRET_LINE}"));
    // Act
    let out = bin()
        .args(["review", "--base", "main", "--no-model", "--output", "json"])
        .current_dir(&dir)
        .output()
        .expect("run furet review");
    // Assert: only the added line-22 secret is reported; the line-21 secret
    // is context and stays out.
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("invalid JSON: {e}\n{stdout}"));
    let lines: Vec<u64> = parsed["findings"]
        .as_array()
        .expect("findings array")
        .iter()
        .filter(|f| f["rule_id"] == "sec/hardcoded-secret")
        .map(|f| f["line"].as_u64().expect("line"))
        .collect();
    assert_eq!(lines, vec![22], "stdout: {stdout}");
    assert_eq!(out.status.code(), Some(1));
    let _ = fs::remove_dir_all(&dir);
}

fn review_staged_json(dir: &PathBuf) -> (i32, String, String) {
    let out = bin()
        .args(["review", "--staged", "--no-model", "--output", "json"])
        .current_dir(dir)
        .output()
        .expect("run furet review");
    (
        out.status.code().unwrap(),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

#[test]
fn review_finds_secrets_under_real_a_and_b_directories() {
    // Arrange: real top-level `a/` and `b/` directories (issue #105): the
    // pinned diff prefixes must never be stripped from bare -z paths.
    let dir = fresh_git_repo();
    fs::create_dir_all(dir.join("a")).unwrap();
    fs::create_dir_all(dir.join("b")).unwrap();
    fs::write(
        dir.join("a/k.py"),
        "api_key = \"0123456789abcdef0123456789abc001\"\n",
    )
    .unwrap();
    fs::write(
        dir.join("b/k.py"),
        "api_key = \"0123456789abcdef0123456789abc002\"\n",
    )
    .unwrap();
    git(&dir, &["add", "-A"]);
    // Act
    let (code, stdout, stderr) = review_staged_json(&dir);
    // Assert: both files reviewed (no silent file_content miss).
    assert_eq!(code, 1, "stderr: {stderr}");
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("invalid JSON: {e}\n{stdout}"));
    let files: Vec<&str> = parsed["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["file"].as_str().unwrap())
        .collect();
    assert!(files.contains(&"a/k.py"), "files: {files:?}");
    assert!(files.contains(&"b/k.py"), "files: {files:?}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_matches_space_tab_quote_and_non_ascii_paths() {
    // Arrange: paths with a space, a tab, a double quote (C-quoted by git
    // in +++ lines) and non-ASCII bytes (raw under quotePath=false).
    let dir = fresh_git_repo();
    let secret = |n: &str| format!("api_key = \"0123456789abcdef0123456789abc0{n}\"\n");
    fs::write(dir.join("file with space.py"), secret("31")).unwrap();
    fs::write(dir.join("tab\tname.py"), secret("32")).unwrap();
    fs::write(dir.join("quote\"d.py"), secret("33")).unwrap();
    fs::write(dir.join("r\u{e9}sum\u{e9}.py"), secret("34")).unwrap();
    git(&dir, &["add", "-A"]);
    // Act
    let (code, stdout, stderr) = review_staged_json(&dir);
    // Assert: every odd path joined its hunks and produced a finding.
    assert_eq!(code, 1, "stderr: {stderr}");
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("invalid JSON: {e}\n{stdout}"));
    let files: Vec<&str> = parsed["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["file"].as_str().unwrap())
        .collect();
    assert_eq!(files.len(), 4, "files: {files:?}");
    for expected in [
        "file with space.py",
        "tab\tname.py",
        "quote\"d.py",
        "r\u{e9}sum\u{e9}.py",
    ] {
        assert!(
            files.contains(&expected),
            "missing {expected:?} in {files:?}"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_whole_file_rule_fires_when_file_grows_past_threshold() {
    // Arrange: base commits a 10-line file; the change grows it past the
    // 400-line threshold. The added range covers only the tail, but the
    // whole-file hygiene rule anchors at line 1 (issue #105).
    let dir = fresh_git_repo();
    fs::write(
        dir.join("big.rs"),
        (0..10)
            .map(|i| format!("let v{i} = {i};\n"))
            .collect::<String>(),
    )
    .unwrap();
    git(&dir, &["add", "-A"]);
    git(&dir, &["commit", "--no-gpg-sign", "-m", "small"]);
    let grown: String = (0..1001).map(|i| format!("let w{i} = {i};\n")).collect();
    fs::write(dir.join("big.rs"), grown).unwrap();
    git(&dir, &["add", "-A"]);
    // Act
    let (code, stdout, stderr) = review_staged_json(&dir);
    // Assert: oversize-file fires despite line 1 being outside added ranges.
    assert_eq!(code, 0, "stderr: {stderr}\nstdout: {stdout}"); // Suggestion < issue default
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("invalid JSON: {e}\n{stdout}"));
    let rules: Vec<&str> = parsed["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule_id"].as_str().unwrap())
        .collect();
    assert!(rules.contains(&"hygiene/oversize-file"), "rules: {rules:?}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_line_scoped_rules_stay_filtered_on_grown_file() {
    // Arrange: near-miss for the whole-file exemption — the grown file
    // also carries an untouched secret on line 1 (below the added tail).
    let dir = fresh_git_repo();
    let mut body = String::from("api_key = \"0123456789abcdef0123456789abc099\"\n");
    body.push_str(
        &(0..9)
            .map(|i| format!("let v{i} = {i};\n"))
            .collect::<String>(),
    );
    fs::write(dir.join("mixed.rs"), body).unwrap();
    git(&dir, &["add", "-A"]);
    git(&dir, &["commit", "--no-gpg-sign", "-m", "small"]);
    let grown: String =
        std::iter::once("api_key = \"0123456789abcdef0123456789abc099\"\n".to_string())
            .chain((0..1000).map(|i| format!("let w{i} = {i};\n")))
            .collect();
    fs::write(dir.join("mixed.rs"), grown).unwrap();
    git(&dir, &["add", "-A"]);
    // Act
    let (code, stdout, _stderr) = review_staged_json(&dir);
    // Assert: the pre-existing secret (line 1) stays filtered.
    assert_eq!(code, 0, "stdout: {stdout}");
    assert!(!stdout.contains("sec/hardcoded-secret"), "stdout: {stdout}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_rename_only_into_workflows_is_reviewed() {
    // Arrange: a violating workflow committed at the root, then renamed
    // (R100, no content hunks) into .github/workflows/ (issue #105).
    let dir = fresh_git_repo();
    fs::write(
        dir.join("wf.yml"),
        "name: deploy\non: push\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    steps:\n      - run: gh pr merge 1\n",
    )
    .unwrap();
    git(&dir, &["add", "-A"]);
    git(&dir, &["commit", "--no-gpg-sign", "-m", "wf"]);
    fs::create_dir_all(dir.join(".github/workflows")).unwrap();
    git(&dir, &["mv", "wf.yml", ".github/workflows/wf.yml"]);
    // Act
    let (code, stdout, stderr) = review_staged_json(&dir);
    // Assert: the rename-only diff still surfaces the violation at dst.
    assert_eq!(code, 1, "stderr: {stderr}");
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("invalid JSON: {e}\n{stdout}"));
    let findings = parsed["findings"].as_array().unwrap();
    assert!(
        findings
            .iter()
            .any(|f| f["rule_id"] == "wf/missing-permission"
                && f["file"] == ".github/workflows/wf.yml"),
        "findings: {findings:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_nul_byte_file_is_still_reviewed() {
    // Arrange: a file whose added content contains a NUL byte; git marks
    // it binary (no hunks) but it must still be read as text (issue #105).
    let dir = fresh_git_repo();
    fs::write(
        dir.join("nul.py"),
        "api_key = \"0123456789abcdef0123456789abc044\"\n\0\n",
    )
    .unwrap();
    git(&dir, &["add", "-A"]);
    // Act
    let (code, stdout, stderr) = review_staged_json(&dir);
    // Assert: reviewed in full, not skipped as binary.
    assert_eq!(code, 1, "stderr: {stderr}");
    assert!(stdout.contains("sec/hardcoded-secret"), "stdout: {stdout}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_trigger_only_change_fires_pull_request_target() {
    // Arrange: a workflow that checks out PR-head code under `pull_request`,
    // then a trigger-only switch to `pull_request_target` (issue #105). The
    // added range covers only the trigger line, but the whole-file rule
    // anchors at the untouched checkout line.
    let dir = fresh_git_repo();
    let wf = |trigger: &str| {
        format!(
            "name: ci\non:\n  {trigger}:\njobs:\n  ci:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n        with:\n          ref: ${{{{ github.event.pull_request.head.sha }}}}\n      - run: make test\n"
        )
    };
    fs::create_dir_all(dir.join(".github/workflows")).unwrap();
    fs::write(dir.join(".github/workflows/ci.yml"), wf("pull_request")).unwrap();
    git(&dir, &["add", "-A"]);
    git(&dir, &["commit", "--no-gpg-sign", "-m", "ci"]);
    fs::write(
        dir.join(".github/workflows/ci.yml"),
        wf("pull_request_target"),
    )
    .unwrap();
    git(&dir, &["add", "-A"]);
    // Act
    let (code, stdout, stderr) = review_staged_json(&dir);
    // Assert: the rule fires despite the flagged checkout line being untouched.
    assert_eq!(code, 1, "stderr: {stderr}\nstdout: {stdout}");
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("invalid JSON: {e}\n{stdout}"));
    let findings = parsed["findings"].as_array().unwrap();
    assert!(
        findings
            .iter()
            .any(|f| f["rule_id"] == "wf/pull-request-target"
                && f["file"] == ".github/workflows/ci.yml"),
        "findings: {findings:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_deletion_only_edit_does_not_resurrect_pre_existing_issue() {
    // Arrange: a committed file with a pre-existing percent-bounds issue on
    // line 1 and a removable comment; the change deletes only the comment
    // line (issue #105). Hunks exist with zero added lines, so the file
    // must stay line-scoped instead of falling back to full review.
    // The value is computed so this test source carries no out-of-bounds
    // percent literal of its own (the rule must fire only in the fixture).
    let out_of_bounds = 15 * 10;
    let dir = fresh_git_repo();
    fs::write(
        dir.join("metrics.py"),
        format!("percent = {out_of_bounds}\n# marker comment\n"),
    )
    .unwrap();
    git(&dir, &["add", "-A"]);
    git(&dir, &["commit", "--no-gpg-sign", "-m", "metrics"]);
    fs::write(
        dir.join("metrics.py"),
        format!("percent = {out_of_bounds}\n"),
    )
    .unwrap();
    git(&dir, &["add", "-A"]);
    // Act
    let (code, stdout, stderr) = review_staged_json(&dir);
    // Assert: the pre-existing issue (line 1, untouched) stays filtered.
    assert_eq!(code, 0, "stderr: {stderr}\nstdout: {stdout}");
    assert!(!stdout.contains("num/percent-bounds"), "stdout: {stdout}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_closed_stdout_pipe_exits_zero_not_panic() {
    // Arrange: a diff with enough findings to exceed the pipe buffer, so
    // the report write hits EPIPE after `head -c 1` exits (issue #105).
    let dir = fresh_git_repo();
    let many: String = (0..600)
        .map(|i| format!("api_key = \"0123456789abcdef0123456789{i:03}\"\n"))
        .collect();
    fs::write(dir.join("many.py"), many).unwrap();
    git(&dir, &["add", "-A"]);
    let bin_path = env!("CARGO_BIN_EXE_furet");
    let script = format!("set -o pipefail; '{bin_path}' review --staged --no-model | head -c 1");
    // Act
    let out = Command::new("bash")
        .arg("-c")
        .arg(&script)
        .current_dir(&dir)
        .output()
        .expect("run pipeline");
    // Assert: clean exit 0; a panic would surface as exit 101 via pipefail.
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scan_does_not_follow_symlinks_outside_the_tree() {
    // Arrange: a plain (non-repo) dir with a symlinked directory and a
    // symlinked file pointing outside, both holding secrets (issue #105).
    let outside = std::env::temp_dir().join(format!("furet-symlink-out-{}", std::process::id()));
    let _ = fs::remove_dir_all(&outside);
    fs::create_dir_all(&outside).unwrap();
    fs::write(
        outside.join("evil.py"),
        "api_key = \"0123456789abcdef0123456789abc055\"\n",
    )
    .unwrap();
    fs::write(
        outside.join("evil2.py"),
        "api_key = \"0123456789abcdef0123456789abc056\"\n",
    )
    .unwrap();
    let dir = std::env::temp_dir().join(format!("furet-symlink-in-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("clean.py"), "clean = true\n").unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, dir.join("linkdir")).unwrap();
        std::os::unix::fs::symlink(outside.join("evil2.py"), dir.join("linkfile.py")).unwrap();
    }
    // Act
    let out = bin()
        .args(["scan", dir.to_str().unwrap(), "--output", "json"])
        .output()
        .expect("run furet scan");
    // Assert: nothing from outside the tree leaked into the report.
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("evil"), "stdout: {stdout}");
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&outside);
}

#[cfg(unix)]
#[test]
fn scan_in_git_repo_does_not_follow_symlinks() {
    // Arrange: a git repo with a regular secret file plus a tracked and an
    // untracked symlink, each pointing at a secret outside (issue #170).
    let outside = std::env::temp_dir().join(format!("furet-gitlink-out-{}", std::process::id()));
    let _ = fs::remove_dir_all(&outside);
    fs::create_dir_all(&outside).unwrap();
    fs::write(
        outside.join("evil.py"),
        "api_key = \"0123456789abcdef0123456789abc170\"\n",
    )
    .unwrap();
    let dir = fresh_git_repo();
    fs::write(
        dir.join("real.py"),
        "api_key = \"0123456789abcdef0123456789abc171\"\n",
    )
    .unwrap();
    std::os::unix::fs::symlink(outside.join("evil.py"), dir.join("tracked_link.py")).unwrap();
    git(&dir, &["add", "real.py", "tracked_link.py"]);
    std::os::unix::fs::symlink(outside.join("evil.py"), dir.join("untracked_link.py")).unwrap();
    // Act
    let out = bin()
        .args(["scan", dir.to_str().unwrap(), "--output", "json"])
        .output()
        .expect("run furet scan");
    // Assert: the regular file is still scanned; neither link is read.
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "stdout: {stdout}");
    assert!(stdout.contains("real.py"), "stdout: {stdout}");
    assert!(!stdout.contains("_link.py"), "stdout: {stdout}");
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&outside);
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
fn review_with_diff_noprefix_config_still_finds_secrets() {
    // Arrange: #104 change gate — diff.noprefix=true must not corrupt the
    // explicit-prefix output shape.
    let dir = fresh_git_repo();
    fs::write(
        dir.join("secret.py"),
        "api_key = \"0123456789abcdef0123456789abc077\"\n",
    )
    .unwrap();
    git(&dir, &["add", "-A"]);
    git(&dir, &["config", "diff.noprefix", "true"]);
    // Act
    let (code, stdout, stderr) = review_staged_json(&dir);
    // Assert
    assert_eq!(code, 1, "stderr: {stderr}");
    assert!(stdout.contains("sec/hardcoded-secret"), "stdout: {stdout}");
    let _ = fs::remove_dir_all(&dir);
}

/// Line numbers of every finding in a `--output json` report.
fn finding_lines(stdout: &str) -> Vec<(String, u64)> {
    let parsed: serde_json::Value =
        serde_json::from_str(stdout).unwrap_or_else(|e| panic!("invalid JSON: {e}\n{stdout}"));
    parsed["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["file"].as_str().unwrap().to_string(),
                f["line"].as_u64().unwrap(),
            )
        })
        .collect()
}

#[test]
fn review_crafted_plus_header_line_does_not_hide_later_hunk() {
    // Arrange (#167): line 2 becomes `++ /dev/null`, which the zero-context
    // diff renders as `+++ /dev/null` inside hunk 1; line 12 adds a secret
    // in hunk 2.
    let dir = fresh_git_repo();
    let base: Vec<String> = (1..=20).map(|i| format!("x{i} = {i}\n")).collect();
    fs::write(dir.join("app.py"), base.concat()).unwrap();
    git(&dir, &["add", "-A"]);
    git(&dir, &["commit", "--no-gpg-sign", "-m", "app"]);
    let mut changed = base.clone();
    changed[1] = "++ /dev/null\n".to_string();
    changed[11] = "api_key = \"0123456789abcdef0123456789abc167\"\n".to_string();
    fs::write(dir.join("app.py"), changed.concat()).unwrap();
    git(&dir, &["add", "-A"]);
    // Act
    let (code, stdout, stderr) = review_staged_json(&dir);
    // Assert: hunk 2 survives and its secret fails the gate.
    assert_eq!(code, 1, "stderr: {stderr}\nstdout: {stdout}");
    assert!(
        finding_lines(&stdout).contains(&("app.py".to_string(), 12)),
        "stdout: {stdout}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_staged_colon_prefixed_path_reads_stage_zero() {
    // Arrange (#167): `:1:foo.py` would name stage 1 of `foo.py`.
    let dir = fresh_git_repo();
    fs::write(
        dir.join("1:foo.py"),
        "api_key = \"0123456789abcdef0123456789abc168\"\n",
    )
    .unwrap();
    git(&dir, &["add", "-A"]);
    // Act
    let (code, stdout, stderr) = review_staged_json(&dir);
    // Assert
    assert_eq!(code, 1, "stderr: {stderr}\nstdout: {stdout}");
    assert!(
        finding_lines(&stdout).contains(&("1:foo.py".to_string(), 1)),
        "stdout: {stdout}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_non_utf8_changed_path_exits_two_with_actionable_error() {
    // Arrange (#167): stage a blob under a non-UTF-8 path through the
    // index, since some filesystems (APFS) reject such filenames.
    let dir = fresh_git_repo();
    fs::write(
        dir.join("ok.py"),
        "api_key = \"0123456789abcdef0123456789abc169\"\n",
    )
    .unwrap();
    let hash = Command::new("git")
        .arg("-C")
        .arg(&dir)
        .args(["hash-object", "-w", "ok.py"])
        .output()
        .expect("run git hash-object");
    assert!(hash.status.success());
    let sha = String::from_utf8(hash.stdout).unwrap();
    let mut entry = format!("100644 {}\tbad", sha.trim()).into_bytes();
    entry.extend_from_slice(b"\xff.py\n");
    let mut child = Command::new("git")
        .arg("-C")
        .arg(&dir)
        .args(["update-index", "--add", "--index-info"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .expect("spawn git update-index");
    std::io::Write::write_all(child.stdin.as_mut().unwrap(), &entry).unwrap();
    if !child.wait().expect("wait git update-index").success() {
        eprintln!("skipping: git cannot index a non-UTF-8 path here");
        let _ = fs::remove_dir_all(&dir);
        return;
    }
    // Act
    let (code, stdout, stderr) = review_staged_json(&dir);
    // Assert: environment error, never a silent clean pass.
    assert_eq!(code, 2, "stderr: {stderr}\nstdout: {stdout}");
    assert!(stderr.contains("not valid UTF-8"), "stderr: {stderr}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_staged_unloadable_gitlink_stays_non_fatal() {
    // Arrange (#167): a staged submodule gitlink whose commit is absent,
    // so its content load fails; that must not turn into an error.
    let dir = fresh_git_repo();
    let cacheinfo = format!("160000,{},sub", "5".repeat(40));
    git(&dir, &["update-index", "--add", "--cacheinfo", &cacheinfo]);
    // Act
    let (code, stdout, stderr) = review_staged_json(&dir);
    // Assert
    assert_eq!(code, 0, "stderr: {stderr}\nstdout: {stdout}");
    let _ = fs::remove_dir_all(&dir);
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
