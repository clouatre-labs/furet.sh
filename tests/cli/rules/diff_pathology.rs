// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Diff-parsing pathology tests (issue #167): crafted `+++` headers,
//! colon-prefixed paths, non-UTF-8 paths, and unloadable gitlinks.

use super::finding_lines;
use crate::common::{commit_file, fresh_git_repo, furet, git, stage_file, unique_temp_dir};
use crate::review_staged_json;
use std::fs;
use std::process::Command;

#[test]
fn review_crafted_plus_header_line_does_not_hide_later_hunk() {
    // Arrange (#167): line 2 becomes `++ /dev/null`, which the zero-context
    // diff renders as `+++ /dev/null` inside hunk 1; line 12 adds a secret
    // in hunk 2.
    let dir = fresh_git_repo();
    let base: Vec<String> = (1..=20).map(|i| format!("x{i} = {i}\n")).collect();
    commit_file(&dir, "app.py", base.concat());
    let mut changed = base.clone();
    changed[1] = "++ /dev/null\n".to_string();
    changed[11] = "api_key = \"0123456789abcdef0123456789abc167\"\n".to_string();
    stage_file(&dir, "app.py", changed.concat());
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
    stage_file(
        &dir,
        "1:foo.py",
        "api_key = \"0123456789abcdef0123456789abc168\"\n",
    );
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

#[test]
fn review_staged_gitlink_with_a_local_commit_has_no_content() {
    // Arrange (#278): the gitlink names a commit this repository does hold,
    // whose own patch is longer than the oversize-file threshold.
    let dir = fresh_git_repo();
    commit_file(&dir, "big.txt", "line\n".repeat(500));
    let out = Command::new("git")
        .arg("-C")
        .arg(&dir)
        .args(["rev-parse", "HEAD"])
        .output()
        .expect("run git");
    let head = String::from_utf8_lossy(&out.stdout);
    let cacheinfo = format!("160000,{},sub", head.trim());
    git(&dir, &["update-index", "--add", "--cacheinfo", &cacheinfo]);
    // Act
    let (code, stdout, stderr) = review_staged_json(&dir);
    // Assert: the commit is not reviewed as if it were the file's content.
    assert_eq!(code, 0, "stderr: {stderr}\nstdout: {stdout}");
    assert!(!stdout.contains("oversize-file"), "stdout: {stdout}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_in_a_partial_clone_does_not_fetch_a_submodule_commit() {
    // Arrange (#278): in a partial clone, git tries to fetch any object the
    // clone lacks, and dies when the remote does not have it either.
    let origin = fresh_git_repo();
    git(&origin, &["config", "uploadpack.allowFilter", "true"]);
    let cacheinfo = format!("160000,{},sub", "5".repeat(40));
    git(
        &origin,
        &["update-index", "--add", "--cacheinfo", &cacheinfo],
    );
    git(&origin, &["commit", "--no-gpg-sign", "-m", "add submodule"]);
    let clone = unique_temp_dir("furet-partial-clone");
    let url = format!("file://{}", origin.display());
    let target = clone.to_str().unwrap();
    git(&origin, &["clone", "--filter=blob:none", &url, target]);
    // Act
    let out = furet(&clone, &["review", "--no-model", "--base", "HEAD~1"]);
    // Assert
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "stderr: {stderr}");
    let _ = fs::remove_dir_all(&origin);
    let _ = fs::remove_dir_all(&clone);
}
