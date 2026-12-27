// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! `wf/removed-permissions` diff-mode churn-guard tests.

use crate::common::{fresh_git_repo, git};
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
    fs::create_dir_all(dir.join(".github/workflows")).unwrap();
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
    fs::write(dir.join(".github/workflows/deploy.yml"), wf(true)).unwrap();
    git(&dir, &["add", "-A"]);
    git(&dir, &["commit", "--no-gpg-sign", "-m", "wf"]);
    fs::write(dir.join(".github/workflows/deploy.yml"), wf(false)).unwrap();
    git(&dir, &["add", "-A"]);
    // Act
    let (code, stdout, stderr) = review_staged_json(&dir);
    // Assert
    assert_eq!(code, 1, "stderr: {stderr}");
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("invalid JSON: {e}\n{stdout}"));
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
    fs::create_dir_all(dir.join(".github/workflows")).unwrap();
    let wf = |swapped: bool| {
        if swapped {
            "name: deploy\non: push\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    permissions:\n      pull-requests: write\n      contents: read\n    steps:\n      - run: gh pr merge 1\n"
        } else {
            "name: deploy\non: push\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    permissions:\n      contents: read\n      pull-requests: write\n    steps:\n      - run: gh pr merge 1\n"
        }
    };
    fs::write(dir.join(".github/workflows/deploy.yml"), wf(false)).unwrap();
    git(&dir, &["add", "-A"]);
    git(&dir, &["commit", "--no-gpg-sign", "-m", "wf"]);
    fs::write(dir.join(".github/workflows/deploy.yml"), wf(true)).unwrap();
    git(&dir, &["add", "-A"]);
    // Act
    let (code, stdout, stderr) = review_staged_json(&dir);
    // Assert
    assert_eq!(code, 0, "stderr: {stderr}");
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("invalid JSON: {e}\n{stdout}"));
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
    fs::create_dir_all(dir.join(".github/workflows")).unwrap();
    let before = "name: deploy\non: push\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    permissions:\n      pull-requests: write\n    steps:\n      - run: gh pr merge 1\n  report:\n    runs-on: ubuntu-latest\n    permissions:\n      contents: read\n    steps:\n      - run: gh pr view 1\n";
    let after = "name: deploy\non: push\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    steps:\n      - run: gh pr merge 1\n  report:\n    runs-on: ubuntu-latest\n    permissions:\n      contents: read\n      pull-requests: read\n    steps:\n      - run: gh pr view 1\n";
    fs::write(dir.join(".github/workflows/deploy.yml"), before).unwrap();
    git(&dir, &["add", "-A"]);
    git(&dir, &["commit", "--no-gpg-sign", "-m", "wf"]);
    fs::write(dir.join(".github/workflows/deploy.yml"), after).unwrap();
    git(&dir, &["add", "-A"]);
    // Act
    let (code, stdout, stderr) = review_staged_json(&dir);
    // Assert
    assert_eq!(code, 1, "stderr: {stderr}");
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("invalid JSON: {e}\n{stdout}"));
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
