// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Scan-targeting and scan-exit tests split from tests/cli.rs (issue #208).

use crate::common::{bin, fresh_git_repo, git};
use crate::fixtures_dir;
use std::fs;
use std::path::PathBuf;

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
