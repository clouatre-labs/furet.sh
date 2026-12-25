// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Workflow-rule diff-path tests: real `a/`/`b/` directories, odd path
//! spellings, rename-only into `.github/workflows/`, NUL-byte content,
//! and the trigger-only whole-file anchor.

use crate::common::{fresh_git_repo, git};
use crate::review_staged_json;
use std::fs;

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
