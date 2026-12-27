// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! `wf/removed-permissions` diff-mode churn-guard tests.

use crate::common::{commit_file, fresh_git_repo, json, stage_file};
use crate::review_staged_json;
use std::fs;

#[test]
fn review_removed_permissions_block_fires_removed_permissions() {
    // Arrange: a workflow committed with a least-privilege permissions
    // block, then a staged edit stripping the block entirely. The
    // post-image retains privileged `gh` usage, so wf/missing-permission
    // co-fires (documented); exactly one wf/removed-permissions finding
    // must anchor at the first removed permissions line.
    let dir = fresh_git_repo();
    let wf = |perms: bool| {
        format!(
            "name: deploy\non: push\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n{}    steps:\n      - run: gh pr merge 1\n",
            if perms {
                "    permissions:\n      pull-requests: write\n"
            } else {
                ""
            }
        )
    };
    commit_file(&dir, ".github/workflows/deploy.yml", wf(true));
    stage_file(&dir, ".github/workflows/deploy.yml", wf(false));
    // Act
    let (code, stdout, stderr) = review_staged_json(&dir);
    // Assert
    assert_eq!(code, 1, "stderr: {stderr}");
    let parsed = json(&stdout);
    let findings = parsed["findings"].as_array().unwrap();
    let removed: Vec<&serde_json::Value> = findings
        .iter()
        .filter(|f| f["rule_id"] == "wf/removed-permissions")
        .collect();
    assert_eq!(removed.len(), 1, "findings: {findings:?}");
    assert_eq!(removed[0]["file"], ".github/workflows/deploy.yml");
    assert_eq!(removed[0]["line"], 6);
    assert!(
        findings
            .iter()
            .any(|f| f["rule_id"] == "wf/missing-permission"),
        "documented co-fire with wf/missing-permission: {findings:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_scope_key_removed_and_readded_same_hunk_stays_silent() {
    // Arrange: a staged edit that removes and re-adds the permissions key
    // inside the same hunk (reordered scopes). The post-image still carries
    // the block and its scopes, so wf/removed-permissions must stay silent
    // even though wf/missing-permission co-fires (documented).
    let dir = fresh_git_repo();
    let wf = |swapped: bool| {
        if swapped {
            "name: deploy\non: push\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    permissions:\n      pull-requests: write\n      contents: read\n    steps:\n      - run: gh pr merge 1\n"
        } else {
            "name: deploy\non: push\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    permissions:\n      contents: read\n      pull-requests: write\n    steps:\n      - run: gh pr merge 1\n"
        }
    };
    commit_file(&dir, ".github/workflows/deploy.yml", wf(false));
    stage_file(&dir, ".github/workflows/deploy.yml", wf(true));
    // Act
    let (code, stdout, stderr) = review_staged_json(&dir);
    // Assert
    assert_eq!(code, 0, "stderr: {stderr}");
    let parsed = json(&stdout);
    let findings = parsed["findings"].as_array().unwrap();
    assert!(
        findings
            .iter()
            .all(|f| f["rule_id"] != "wf/removed-permissions"),
        "key re-added in the same hunk must stay silent: {findings:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_block_removal_with_unrelated_added_scope_elsewhere_still_fires() {
    // Arrange: one staged edit removing the permissions block in one hunk
    // while adding an unrelated scope line elsewhere in the file (a scope
    // added under a second job's pre-existing permissions block). Block-key
    // removal dominates: the added scope line must not silence the finding,
    // which anchors at the removed permissions line. The workflow keeps
    // privileged `gh` usage, so wf/missing-permission co-fires (documented).
    let dir = fresh_git_repo();
    let before = "name: deploy\non: push\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    permissions:\n      pull-requests: write\n    steps:\n      - run: gh pr merge 1\n  report:\n    runs-on: ubuntu-latest\n    permissions:\n      contents: read\n    steps:\n      - run: gh pr view 1\n";
    let after = "name: deploy\non: push\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    steps:\n      - run: gh pr merge 1\n  report:\n    runs-on: ubuntu-latest\n    permissions:\n      contents: read\n      pull-requests: read\n    steps:\n      - run: gh pr view 1\n";
    commit_file(&dir, ".github/workflows/deploy.yml", before);
    stage_file(&dir, ".github/workflows/deploy.yml", after);
    // Act
    let (code, stdout, stderr) = review_staged_json(&dir);
    // Assert
    assert_eq!(code, 1, "stderr: {stderr}");
    let parsed = json(&stdout);
    let findings = parsed["findings"].as_array().unwrap();
    let removed: Vec<&serde_json::Value> = findings
        .iter()
        .filter(|f| f["rule_id"] == "wf/removed-permissions")
        .collect();
    assert_eq!(removed.len(), 1, "findings: {findings:?}");
    assert_eq!(removed[0]["file"], ".github/workflows/deploy.yml");
    assert_eq!(removed[0]["line"], 6);
    assert!(
        findings
            .iter()
            .any(|f| f["rule_id"] == "wf/missing-permission"),
        "documented co-fire with wf/missing-permission: {findings:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Workflow with a top-level `permissions: {}` and three jobs that each
/// carry their own block, the shape the tests below edit.
const THREE_JOBS: &str = "name: ci\non: push\npermissions: {}\njobs:\n  lint:\n    runs-on: ubuntu-latest\n    permissions:\n      contents: read\n    steps:\n      - run: make lint\n  coverage:\n    runs-on: ubuntu-latest\n    permissions:\n      contents: read\n    steps:\n      - run: make coverage\n  test:\n    runs-on: ubuntu-latest\n    permissions:\n      contents: read\n    steps:\n      - run: make test\n";
const COVERAGE_JOB: &str = "  coverage:\n    runs-on: ubuntu-latest\n    permissions:\n      contents: read\n    steps:\n      - run: make coverage\n";
const TEST_JOB_HEAD: &str =
    "  test:\n    runs-on: ubuntu-latest\n    permissions:\n      contents: read\n";
const TEST_JOB_HEAD_STRIPPED: &str = "  test:\n    runs-on: ubuntu-latest\n";

/// Review a staged edit of `THREE_JOBS` to `after`; return the exit code
/// and the number of `wf/removed-permissions` findings.
fn review_three_jobs_edit(after: &str) -> (i32, usize) {
    assert_ne!(after, THREE_JOBS, "the edit must change the workflow");
    let dir = fresh_git_repo();
    commit_file(&dir, ".github/workflows/ci.yml", THREE_JOBS);
    stage_file(&dir, ".github/workflows/ci.yml", after);
    let (code, stdout, _) = review_staged_json(&dir);
    let count = json(&stdout)["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule_id"] == "wf/removed-permissions")
        .count();
    let _ = fs::remove_dir_all(&dir);
    (code, count)
}

#[test]
fn review_deleted_job_with_its_block_stays_silent() {
    // Arrange: `coverage` is deleted; `lint` and `test` keep their blocks.
    let after = THREE_JOBS.replace(COVERAGE_JOB, "");
    // Act
    let result = review_three_jobs_edit(&after);
    // Assert
    assert_eq!(result, (0, 0));
}

#[test]
fn review_deleted_job_and_stripped_remaining_job_fires() {
    // Arrange: `coverage` is deleted and `test` loses its block.
    let after = THREE_JOBS
        .replace(COVERAGE_JOB, "")
        .replace(TEST_JOB_HEAD, TEST_JOB_HEAD_STRIPPED);
    // Act
    let (_, count) = review_three_jobs_edit(&after);
    // Assert
    assert_eq!(count, 1);
}

#[test]
fn review_removed_top_level_block_fires_although_jobs_keep_theirs() {
    // Arrange: only the top-level block is removed.
    let after = THREE_JOBS.replace("permissions: {}\n", "");
    // Act
    let (_, count) = review_three_jobs_edit(&after);
    // Assert
    assert_eq!(count, 1);
}

#[test]
fn review_block_removed_from_a_staying_job_fires() {
    // Arrange: no job is deleted; `test` loses its block.
    let after = THREE_JOBS.replace(TEST_JOB_HEAD, TEST_JOB_HEAD_STRIPPED);
    // Act
    let (_, count) = review_three_jobs_edit(&after);
    // Assert
    assert_eq!(count, 1);
}
