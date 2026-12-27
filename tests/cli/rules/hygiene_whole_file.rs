// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Whole-file hygiene rule tests (oversize-file, added-lines filter).

use crate::common::{commit_file, fresh_git_repo, furet, git, json, stage_file};
use crate::review_staged_json;
use std::fs;
use std::path::Path;

/// Files that `hygiene/oversize-file` flags in `furet review <args>`.
fn oversize_files(dir: &Path, args: &[&str]) -> Vec<String> {
    let args = [&["review", "--no-model", "--output", "json"], args].concat();
    let out = furet(dir, &args);
    let parsed = json(&String::from_utf8_lossy(&out.stdout));
    let findings = parsed["findings"].as_array().unwrap().iter();
    findings
        .filter(|f| f["rule_id"] == "hygiene/oversize-file")
        .map(|f| f["file"].as_str().unwrap().to_string())
        .collect()
}

/// [`oversize_files`] for the staged change in each diff mode: `--staged`,
/// the working tree, then `--base` once the change is committed.
fn oversize_files_in_each_mode(dir: &Path) -> [Vec<String>; 3] {
    let staged = oversize_files(dir, &["--staged"]);
    let working_tree = oversize_files(dir, &[]);
    git(dir, &["commit", "--no-gpg-sign", "-m", "change"]);
    [
        staged,
        working_tree,
        oversize_files(dir, &["--base", "HEAD~1"]),
    ]
}

#[test]
fn review_oversize_file_fires_only_when_the_change_crosses_the_threshold() {
    // Arrange: one file per before/after pair around the 400-line threshold.
    let dir = fresh_git_repo();
    let lines = |n: usize| "line\n".repeat(n);
    commit_file(&dir, "at-then-over.txt", lines(400));
    commit_file(&dir, "over-then-grown.txt", lines(401));
    commit_file(&dir, "over-then-shrunk.txt", lines(500));
    stage_file(&dir, "at-then-over.txt", lines(401));
    stage_file(&dir, "over-then-grown.txt", lines(402));
    stage_file(&dir, "over-then-shrunk.txt", lines(499));
    stage_file(&dir, "new-at.txt", lines(400));
    stage_file(&dir, "new-over.txt", lines(401));
    // Act
    let modes = oversize_files_in_each_mode(&dir);
    // Assert
    for fired in modes {
        assert_eq!(fired, ["at-then-over.txt", "new-over.txt"]);
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_oversize_file_never_fires_on_binary_files() {
    // Arrange: a new and a changed binary, and one that git diffs as text
    // because its first NUL byte comes after the part git inspects.
    let dir = fresh_git_repo();
    let binary = |n: usize| b"\0\xff\n".repeat(n);
    commit_file(&dir, "changed.png", binary(10));
    stage_file(&dir, "changed.png", binary(1000));
    stage_file(&dir, "new.png", binary(1000));
    let late_nul = [b"%PDF line\n".repeat(1000), binary(1)].concat();
    stage_file(&dir, "late-nul.pdf", late_nul);
    // Act
    let modes = oversize_files_in_each_mode(&dir);
    // Assert
    assert_eq!(modes, [const { Vec::<String>::new() }; 3]);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_oversize_file_compares_a_rename_with_its_source() {
    // Arrange: both files are renamed; only one crosses the threshold.
    let dir = fresh_git_repo();
    let lines =
        |name: &str, n: usize| -> String { (0..n).map(|i| format!("{name} line {i}\n")).collect() };
    commit_file(&dir, "a.txt", lines("a", 500));
    commit_file(&dir, "b.txt", lines("b", 390));
    git(&dir, &["mv", "a.txt", "a-moved.txt"]);
    git(&dir, &["mv", "b.txt", "b-moved.txt"]);
    stage_file(&dir, "a-moved.txt", lines("a", 501));
    stage_file(&dir, "b-moved.txt", lines("b", 401));
    // Act
    let modes = oversize_files_in_each_mode(&dir);
    // Assert
    for fired in modes {
        assert_eq!(fired, ["b-moved.txt"]);
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_oversize_file_fires_on_an_intent_to_add_file() {
    // Arrange: `git add -N` puts the path in the index without its content.
    let dir = fresh_git_repo();
    fs::write(dir.join("new.txt"), "line\n".repeat(401)).unwrap();
    git(&dir, &["add", "-N", "new.txt"]);
    // Act + Assert: the working tree has the file; the index has no content.
    assert_eq!(oversize_files(&dir, &[]), ["new.txt"]);
    assert!(oversize_files(&dir, &["--staged"]).is_empty());
    let _ = fs::remove_dir_all(&dir);
}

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
