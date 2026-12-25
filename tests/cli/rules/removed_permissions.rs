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
