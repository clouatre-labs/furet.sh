// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Diff-targeting tests (base/reference/--staged) split from tests/cli.rs (issue #209).

use crate::common::{
    SECRET_LINE, commit_file, fresh_git_repo, furet, git, git_repo_with_branch_secret, json,
    stage_file, unique_temp_dir,
};
use crate::review_staged_json;
use std::fs;

#[test]
fn review_base_alone_diffs_base_dot_dot_dot_head() {
    // Arrange: repo on `feat` with a committed secret; working tree clean.
    let dir = git_repo_with_branch_secret();
    // Act: README-style invocation, no positional reference.
    let out = furet(&dir, &["review", "--base", "main", "--no-model"]);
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
    let out = furet(&dir, &["review", "--base", "feat", "feat", "--no-model"]);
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
    let out = furet(&dir, &["review", "--base", "main", "feat", "--no-model"]);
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
    let out = furet(
        dir.join("deep/nested"),
        &["review", "--base", "main", "--no-model", "--output", "json"],
    );
    // Assert: identical verdict to the root invocation — the finding is
    // found, the repo-root policy resolves, exit 1.
    assert_eq!(
        out.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed = json(&stdout);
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
    let out = furet(&dir, &["review", "--staged", "--no-model"]);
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
    commit_file(&dir, "code.py", format!("{body}{SECRET_LINE}"));
    // Act
    let out = furet(
        &dir,
        &["review", "--base", "main", "--no-model", "--output", "json"],
    );
    // Assert: only the added line-22 secret is reported; the line-21 secret
    // is context and stays out.
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed = json(&stdout);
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

#[test]
fn review_ignores_a_textconv_driver() {
    // Arrange (#287): the driver drops three lines, which would shift the
    // hunk ranges off the added line.
    let dir = fresh_git_repo();
    commit_file(&dir, ".gitattributes", "*.py diff=up\n");
    commit_file(&dir, "a.py", "1\n2\n3\n4\n5\n");
    git(&dir, &["config", "diff.up.textconv", "sed 1,3d"]);
    stage_file(&dir, "a.py", format!("1\n2\n3\n4\n5\n{SECRET_LINE}"));
    // Act
    let (code, stdout, stderr) = review_staged_json(&dir);
    // Assert
    assert_eq!(code, 1, "stderr: {stderr}\nstdout: {stdout}");
    assert_eq!(json(&stdout)["findings"][0]["line"], 6, "stdout: {stdout}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_works_with_a_tracked_file_named_head() {
    // Arrange (#288): `HEAD` names both a revision and a file.
    let dir = fresh_git_repo();
    commit_file(&dir, "HEAD", "x\n");
    stage_file(&dir, "a.py", SECRET_LINE);
    // Act
    let out = furet(&dir, &["review", "--no-model"]);
    // Assert
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stderr: {stderr}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_unknown_base_exits_two_even_when_a_file_has_that_name() {
    // Arrange (#288): the file name must not turn the range into a path.
    let dir = fresh_git_repo();
    commit_file(&dir, "nope...HEAD", "x\n");
    // Act
    let out = furet(&dir, &["review", "--base", "nope", "--no-model"]);
    // Assert: git's own error names the range.
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "stderr: {stderr}");
    assert!(
        stderr.contains("bad revision 'nope...HEAD'"),
        "stderr: {stderr}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_ignores_the_inter_hunk_context_config() {
    // Arrange (#305): the edits surround an existing defect, and the setting
    // would merge both hunks across it.
    let dir = fresh_git_repo();
    commit_file(&dir, "a.py", format!("a\n{SECRET_LINE}b\n"));
    git(&dir, &["config", "diff.interHunkContext", "10"]);
    stage_file(&dir, "a.py", format!("x\n{SECRET_LINE}y\n"));
    // Act
    let (code, stdout, stderr) = review_staged_json(&dir);
    // Assert
    assert_eq!(code, 0, "stderr: {stderr}\nstdout: {stdout}");
    assert_eq!(json(&stdout)["summary"]["total"], 0, "stdout: {stdout}");
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn review_reads_a_symlinks_target_text_not_its_target() {
    use std::os::unix::{ffi::OsStrExt, fs::symlink};
    // Arrange (#289): one link to a secret outside the repository, one whose
    // target text is itself a secret and not valid UTF-8.
    let outside = unique_temp_dir("furet-review-link-out");
    fs::write(outside.join("evil.py"), SECRET_LINE).unwrap();
    let dir = fresh_git_repo();
    symlink(outside.join("evil.py"), dir.join("link.py")).unwrap();
    let text = [SECRET_LINE.trim_end().as_bytes(), b" # caf\xe9"].concat();
    symlink(std::ffi::OsStr::from_bytes(&text), dir.join("text.py")).unwrap();
    git(&dir, &["add", "-A"]);
    // Act
    let out = furet(&dir, &["review", "--no-model", "--output", "json"]);
    let (_, staged, _) = review_staged_json(&dir);
    // Assert: only the target text is reviewed, as with --staged.
    let stdout = String::from_utf8_lossy(&out.stdout);
    let report = json(&stdout);
    assert_eq!(report["summary"]["total"], 1, "stdout: {stdout}");
    assert_eq!(report["findings"][0]["file"], "text.py", "stdout: {stdout}");
    assert_eq!(stdout, staged);
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&outside);
}
