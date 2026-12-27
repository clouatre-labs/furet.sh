// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Whole-file hygiene rule tests (oversize-file, added-lines filter).

use crate::common::{commit_file, fresh_git_repo, json, stage_file};
use crate::review_staged_json;
use std::fs;

#[test]
fn review_whole_file_rule_fires_when_file_grows_past_threshold() {
    // Arrange: base commits a 10-line file; the change grows it past the
    // 400-line threshold. The added range covers only the tail, but the
    // whole-file hygiene rule anchors at line 1 (issue #105).
    let dir = fresh_git_repo();
    let lines = |n: usize| -> String { (0..n).map(|i| format!("let v{i} = {i};\n")).collect() };
    commit_file(&dir, "big.rs", lines(10));
    stage_file(&dir, "big.rs", lines(1001));
    // Act
    let (code, stdout, stderr) = review_staged_json(&dir);
    // Assert: oversize-file fires despite line 1 being outside added ranges.
    assert_eq!(code, 0, "stderr: {stderr}\nstdout: {stdout}"); // Suggestion < issue default
    let parsed = json(&stdout);
    let rules: Vec<&str> = parsed["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule_id"].as_str().unwrap())
        .collect();
    assert!(rules.contains(&"hygiene/oversize-file"), "rules: {rules:?}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_line_scoped_rules_stay_filtered_on_grown_file() {
    // Arrange: near-miss for the whole-file exemption — the grown file
    // also carries an untouched secret on line 1 (below the added tail).
    let dir = fresh_git_repo();
    let mut body = String::from("api_key = \"0123456789abcdef0123456789abc099\"\n");
    body.push_str(
        &(0..9)
            .map(|i| format!("let v{i} = {i};\n"))
            .collect::<String>(),
    );
    commit_file(&dir, "mixed.rs", body);
    let grown: String =
        std::iter::once("api_key = \"0123456789abcdef0123456789abc099\"\n".to_string())
            .chain((0..1000).map(|i| format!("let w{i} = {i};\n")))
            .collect();
    stage_file(&dir, "mixed.rs", grown);
    // Act
    let (code, stdout, _stderr) = review_staged_json(&dir);
    // Assert: the pre-existing secret (line 1) stays filtered.
    assert_eq!(code, 0, "stdout: {stdout}");
    assert!(!stdout.contains("sec/hardcoded-secret"), "stdout: {stdout}");
    let _ = fs::remove_dir_all(&dir);
}
