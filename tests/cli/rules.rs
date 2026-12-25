// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Rule-behavior review tests split from tests/cli.rs (issue #209).

use crate::common::{fresh_git_repo, git};
use crate::review_staged_json;
use std::fs;
use std::process::Command;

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

/// Line numbers of every finding in a `--output json` report.
fn finding_lines(stdout: &str) -> Vec<(String, u64)> {
    let parsed: serde_json::Value =
        serde_json::from_str(stdout).unwrap_or_else(|e| panic!("invalid JSON: {e}\n{stdout}"));
    parsed["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["file"].as_str().unwrap().to_string(),
                f["line"].as_u64().unwrap(),
            )
        })
        .collect()
}

#[test]
fn review_finds_secrets_under_real_a_and_b_directories() {
    // Arrange: real top-level `a/` and `b/` directories (issue #105): the
    // pinned diff prefixes must never be stripped from bare -z paths.
    let dir = fresh_git_repo();
    fs::create_dir_all(dir.join("a")).unwrap();
    fs::create_dir_all(dir.join("b")).unwrap();
    fs::write(
        dir.join("a/k.py"),
        "api_key = \"0123456789abcdef0123456789abc001\"\n",
    )
    .unwrap();
    fs::write(
        dir.join("b/k.py"),
        "api_key = \"0123456789abcdef0123456789abc002\"\n",
    )
    .unwrap();
    git(&dir, &["add", "-A"]);
    // Act
    let (code, stdout, stderr) = review_staged_json(&dir);
    // Assert: both files reviewed (no silent file_content miss).
    assert_eq!(code, 1, "stderr: {stderr}");
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("invalid JSON: {e}\n{stdout}"));
    let files: Vec<&str> = parsed["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["file"].as_str().unwrap())
        .collect();
    assert!(files.contains(&"a/k.py"), "files: {files:?}");
    assert!(files.contains(&"b/k.py"), "files: {files:?}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_matches_space_tab_quote_and_non_ascii_paths() {
    // Arrange: paths with a space, a tab, a double quote (C-quoted by git
    // in +++ lines) and non-ASCII bytes (raw under quotePath=false).
    let dir = fresh_git_repo();
    let secret = |n: &str| format!("api_key = \"0123456789abcdef0123456789abc0{n}\"\n");
    fs::write(dir.join("file with space.py"), secret("31")).unwrap();
    fs::write(dir.join("tab\tname.py"), secret("32")).unwrap();
    fs::write(dir.join("quote\"d.py"), secret("33")).unwrap();
    fs::write(dir.join("r\u{e9}sum\u{e9}.py"), secret("34")).unwrap();
    git(&dir, &["add", "-A"]);
    // Act
    let (code, stdout, stderr) = review_staged_json(&dir);
    // Assert: every odd path joined its hunks and produced a finding.
    assert_eq!(code, 1, "stderr: {stderr}");
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("invalid JSON: {e}\n{stdout}"));
    let files: Vec<&str> = parsed["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["file"].as_str().unwrap())
        .collect();
    assert_eq!(files.len(), 4, "files: {files:?}");
    for expected in [
        "file with space.py",
        "tab\tname.py",
        "quote\"d.py",
        "r\u{e9}sum\u{e9}.py",
    ] {
        assert!(
            files.contains(&expected),
            "missing {expected:?} in {files:?}"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_whole_file_rule_fires_when_file_grows_past_threshold() {
    // Arrange: base commits a 10-line file; the change grows it past the
    // 400-line threshold. The added range covers only the tail, but the
    // whole-file hygiene rule anchors at line 1 (issue #105).
    let dir = fresh_git_repo();
    fs::write(
        dir.join("big.rs"),
        (0..10)
            .map(|i| format!("let v{i} = {i};\n"))
            .collect::<String>(),
    )
    .unwrap();
    git(&dir, &["add", "-A"]);
    git(&dir, &["commit", "--no-gpg-sign", "-m", "small"]);
    let grown: String = (0..1001).map(|i| format!("let w{i} = {i};\n")).collect();
    fs::write(dir.join("big.rs"), grown).unwrap();
    git(&dir, &["add", "-A"]);
    // Act
    let (code, stdout, stderr) = review_staged_json(&dir);
    // Assert: oversize-file fires despite line 1 being outside added ranges.
    assert_eq!(code, 0, "stderr: {stderr}\nstdout: {stdout}"); // Suggestion < issue default
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("invalid JSON: {e}\n{stdout}"));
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
    fs::write(dir.join("mixed.rs"), body).unwrap();
    git(&dir, &["add", "-A"]);
    git(&dir, &["commit", "--no-gpg-sign", "-m", "small"]);
    let grown: String =
        std::iter::once("api_key = \"0123456789abcdef0123456789abc099\"\n".to_string())
            .chain((0..1000).map(|i| format!("let w{i} = {i};\n")))
            .collect();
    fs::write(dir.join("mixed.rs"), grown).unwrap();
    git(&dir, &["add", "-A"]);
    // Act
    let (code, stdout, _stderr) = review_staged_json(&dir);
    // Assert: the pre-existing secret (line 1) stays filtered.
    assert_eq!(code, 0, "stdout: {stdout}");
    assert!(!stdout.contains("sec/hardcoded-secret"), "stdout: {stdout}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_rename_only_into_workflows_is_reviewed() {
    // Arrange: a violating workflow committed at the root, then renamed
    // (R100, no content hunks) into .github/workflows/ (issue #105).
    let dir = fresh_git_repo();
    fs::write(
        dir.join("wf.yml"),
        "name: deploy\non: push\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    steps:\n      - run: gh pr merge 1\n",
    )
    .unwrap();
    git(&dir, &["add", "-A"]);
    git(&dir, &["commit", "--no-gpg-sign", "-m", "wf"]);
    fs::create_dir_all(dir.join(".github/workflows")).unwrap();
    git(&dir, &["mv", "wf.yml", ".github/workflows/wf.yml"]);
    // Act
    let (code, stdout, stderr) = review_staged_json(&dir);
    // Assert: the rename-only diff still surfaces the violation at dst.
    assert_eq!(code, 1, "stderr: {stderr}");
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("invalid JSON: {e}\n{stdout}"));
    let findings = parsed["findings"].as_array().unwrap();
    assert!(
        findings
            .iter()
            .any(|f| f["rule_id"] == "wf/missing-permission"
                && f["file"] == ".github/workflows/wf.yml"),
        "findings: {findings:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_nul_byte_file_is_still_reviewed() {
    // Arrange: a file whose added content contains a NUL byte; git marks
    // it binary (no hunks) but it must still be read as text (issue #105).
    let dir = fresh_git_repo();
    fs::write(
        dir.join("nul.py"),
        "api_key = \"0123456789abcdef0123456789abc044\"\n\0\n",
    )
    .unwrap();
    git(&dir, &["add", "-A"]);
    // Act
    let (code, stdout, stderr) = review_staged_json(&dir);
    // Assert: reviewed in full, not skipped as binary.
    assert_eq!(code, 1, "stderr: {stderr}");
    assert!(stdout.contains("sec/hardcoded-secret"), "stdout: {stdout}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_trigger_only_change_fires_pull_request_target() {
    // Arrange: a workflow that checks out PR-head code under `pull_request`,
    // then a trigger-only switch to `pull_request_target` (issue #105). The
    // added range covers only the trigger line, but the whole-file rule
    // anchors at the untouched checkout line.
    let dir = fresh_git_repo();
    let wf = |trigger: &str| {
        format!(
            "name: ci\non:\n  {trigger}:\njobs:\n  ci:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n        with:\n          ref: ${{{{ github.event.pull_request.head.sha }}}}\n      - run: make test\n"
        )
    };
    fs::create_dir_all(dir.join(".github/workflows")).unwrap();
    fs::write(dir.join(".github/workflows/ci.yml"), wf("pull_request")).unwrap();
    git(&dir, &["add", "-A"]);
    git(&dir, &["commit", "--no-gpg-sign", "-m", "ci"]);
    fs::write(
        dir.join(".github/workflows/ci.yml"),
        wf("pull_request_target"),
    )
    .unwrap();
    git(&dir, &["add", "-A"]);
    // Act
    let (code, stdout, stderr) = review_staged_json(&dir);
    // Assert: the rule fires despite the flagged checkout line being untouched.
    assert_eq!(code, 1, "stderr: {stderr}\nstdout: {stdout}");
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("invalid JSON: {e}\n{stdout}"));
    let findings = parsed["findings"].as_array().unwrap();
    assert!(
        findings
            .iter()
            .any(|f| f["rule_id"] == "wf/pull-request-target"
                && f["file"] == ".github/workflows/ci.yml"),
        "findings: {findings:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_deletion_only_edit_does_not_resurrect_pre_existing_issue() {
    // Arrange: a committed file with a pre-existing percent-bounds issue on
    // line 1 and a removable comment; the change deletes only the comment
    // line (issue #105). Hunks exist with zero added lines, so the file
    // must stay line-scoped instead of falling back to full review.
    // The value is computed so this test source carries no out-of-bounds
    // percent literal of its own (the rule must fire only in the fixture).
    let out_of_bounds = 15 * 10;
    let dir = fresh_git_repo();
    fs::write(
        dir.join("metrics.py"),
        format!("percent = {out_of_bounds}\n# marker comment\n"),
    )
    .unwrap();
    git(&dir, &["add", "-A"]);
    git(&dir, &["commit", "--no-gpg-sign", "-m", "metrics"]);
    fs::write(
        dir.join("metrics.py"),
        format!("percent = {out_of_bounds}\n"),
    )
    .unwrap();
    git(&dir, &["add", "-A"]);
    // Act
    let (code, stdout, stderr) = review_staged_json(&dir);
    // Assert: the pre-existing issue (line 1, untouched) stays filtered.
    assert_eq!(code, 0, "stderr: {stderr}\nstdout: {stdout}");
    assert!(!stdout.contains("num/percent-bounds"), "stdout: {stdout}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_crafted_plus_header_line_does_not_hide_later_hunk() {
    // Arrange (#167): line 2 becomes `++ /dev/null`, which the zero-context
    // diff renders as `+++ /dev/null` inside hunk 1; line 12 adds a secret
    // in hunk 2.
    let dir = fresh_git_repo();
    let base: Vec<String> = (1..=20).map(|i| format!("x{i} = {i}\n")).collect();
    fs::write(dir.join("app.py"), base.concat()).unwrap();
    git(&dir, &["add", "-A"]);
    git(&dir, &["commit", "--no-gpg-sign", "-m", "app"]);
    let mut changed = base.clone();
    changed[1] = "++ /dev/null\n".to_string();
    changed[11] = "api_key = \"0123456789abcdef0123456789abc167\"\n".to_string();
    fs::write(dir.join("app.py"), changed.concat()).unwrap();
    git(&dir, &["add", "-A"]);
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
    fs::write(
        dir.join("1:foo.py"),
        "api_key = \"0123456789abcdef0123456789abc168\"\n",
    )
    .unwrap();
    git(&dir, &["add", "-A"]);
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
