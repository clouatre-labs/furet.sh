// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Minimal git plumbing via `git diff` (no git2 dependency in M0).

use anyhow::{Context, Ok, anyhow};
use std::path::Path;
use std::process::Command;

/// A file changed in a diff, with its unified-diff hunks.
#[derive(Debug, Clone)]
pub struct ChangedFile {
    pub path: String,
    pub hunks: Vec<Hunk>,
}

/// One `@@` hunk with line-count tallies and the retained added lines.
#[derive(Debug, Clone)]
pub struct Hunk {
    pub header: String,
    pub added: usize,
    pub removed: usize,
    /// Added-line text with the diff prefix stripped (redacted and
    /// byte-capped before any payload leaves the process).
    pub added_lines: Vec<String>,
}

/// Which changes to diff.
#[derive(Debug, Clone, Default)]
pub enum DiffTarget {
    /// `git diff HEAD` — unstaged working-tree changes.
    #[default]
    WorkingTree,
    /// `git diff --cached` — staged changes.
    Staged,
    /// `git diff <base>...<ref>`.
    Range { base: String, reference: String },
}

/// Run `git diff` for the target and parse the unified diff.
pub fn changed_files(repo_root: &Path, target: &DiffTarget) -> anyhow::Result<Vec<ChangedFile>> {
    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(repo_root)
        .arg("diff")
        .arg("--no-color")
        .arg("--no-ext-diff");
    match target {
        DiffTarget::WorkingTree => {
            cmd.arg("HEAD");
        }
        DiffTarget::Staged => {
            cmd.arg("--cached");
        }
        DiffTarget::Range { base, reference } => {
            cmd.arg(format!("{base}...{reference}"));
        }
    }
    let output = cmd
        .output()
        .context("failed to run git diff; is git installed?")?;
    if !output.status.success() {
        return Err(anyhow!(
            "git diff failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(parse_unified_diff(&stdout))
}

/// Parse unified diff text into [`ChangedFile`] entries.
pub fn parse_unified_diff(diff: &str) -> Vec<ChangedFile> {
    let mut files: Vec<ChangedFile> = Vec::new();
    let mut current: Option<ChangedFile> = None;
    let mut in_hunk = false;
    for line in diff.lines() {
        if let Some(path) = line.strip_prefix("+++ b/") {
            if let Some(prev) = current.take() {
                files.push(prev);
            }
            current = Some(ChangedFile {
                path: path.to_string(),
                hunks: Vec::new(),
            });
            in_hunk = false;
        } else if line.starts_with("@@") {
            if let Some(file) = current.as_mut() {
                file.hunks.push(Hunk {
                    header: line.to_string(),
                    added: 0,
                    removed: 0,
                    added_lines: Vec::new(),
                });
            }
            in_hunk = true;
        } else if in_hunk {
            let Some(file) = current.as_mut() else {
                continue;
            };
            let Some(hunk) = file.hunks.last_mut() else {
                continue;
            };
            if let Some(added) = line.strip_prefix('+') {
                hunk.added += 1;
                hunk.added_lines.push(added.to_string());
            } else if line.starts_with('-') {
                hunk.removed += 1;
            }
        }
    }
    if let Some(last) = current.take() {
        files.push(last);
    }
    files
}

/// Load the full content of a changed file for rule checking.
/// Working-tree and staged targets read from disk (the tree already
/// reflects those changes); a range target reads the file at the
/// reference commit via `git show`.
pub fn file_content(repo_root: &Path, target: &DiffTarget, path: &str) -> Option<String> {
    match target {
        DiffTarget::WorkingTree | DiffTarget::Staged => {
            std::fs::read_to_string(repo_root.join(path)).ok()
        }
        DiffTarget::Range { reference, .. } => {
            let output = Command::new("git")
                .arg("-C")
                .arg(repo_root)
                .arg("show")
                .arg(format!("{reference}:{path}"))
                .output()
                .ok()?;
            if !output.status.success() {
                return None;
            }
            String::from_utf8(output.stdout).ok()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_unified_diff_retains_added_lines_with_prefix_stripped() {
        let diff = "diff --git a/src/a.rs b/src/a.rs\n\
+++ b/src/a.rs\n\
@@ -1,3 +1,4 @@\n\
 context\n\
-old line\n\
+let x = 1;\n\
+let y = 2;\n\
 more context\n";
        let files = parse_unified_diff(diff);
        assert_eq!(files.len(), 1);
        let hunk = &files[0].hunks[0];
        assert_eq!(hunk.added, 2);
        assert_eq!(hunk.removed, 1);
        assert_eq!(hunk.added_lines, vec!["let x = 1;", "let y = 2;"]);
    }
}
