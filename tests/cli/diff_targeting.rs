// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Diff-targeting tests (base/reference/--staged) split from tests/cli.rs (issue #209).

use crate::common::{
    SECRET_LINE, bin, commit_file, fresh_git_repo, git, git_repo_with_branch_secret,
};
use crate::review_staged_json;
use std::fs;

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
