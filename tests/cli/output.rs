// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Report output format tests (json/sarif/stdout) split from tests/cli.rs (issue #208).

use crate::common::{bin, fresh_git_repo, git, git_repo_with_branch_secret, unique_temp_dir};
use crate::fixtures_dir;
use std::fs;
use std::process::Command;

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
        .env("XDG_STATE_HOME", unique_temp_dir("furet-test-state"))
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
