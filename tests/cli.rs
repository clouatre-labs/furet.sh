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
