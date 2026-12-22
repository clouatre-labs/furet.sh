// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! CLI usage/exit-contract tests split from tests/cli.rs (issue #208).

use crate::common::{bin, git_repo_with_branch_secret};
use std::fs;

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
