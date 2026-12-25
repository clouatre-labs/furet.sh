// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Minimal git plumbing via `git diff` (no git2 dependency in M0).

mod parse;
mod unified;

pub use parse::{dst_path_from_plus_line, parse_name_status};
pub use unified::{hunk_added_range, parse_unified_diff};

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
    /// Removed-line text with the diff prefix stripped. Internal to rule
    /// invocation (`Rule::check_diff`); never serialized into any
    /// decision/state payload.
    pub removed_lines: Vec<String>,
}

impl ChangedFile {
    /// New-file line ranges covered by added lines (issue #102): the
    /// `+start,count` side of every hunk header. Diff-mode review only
    /// reports findings inside these ranges.
    pub fn added_ranges(&self) -> Vec<(u32, u32)> {
        self.hunks
            .iter()
            .filter_map(|h| hunk_added_range(&h.header))
            .collect()
    }
}

/// Which changes to diff.
#[derive(Debug, Clone, Default)]
pub enum DiffTarget {
    /// `git diff HEAD`: staged and unstaged changes to tracked files.
    #[default]
    WorkingTree,
    /// `git diff --cached` — staged changes.
    Staged,
    /// `git diff <base>...<ref>`.
    Range { base: String, reference: String },
}

/// Run `git diff` for the target and parse the unified diff.
pub fn changed_files(repo_root: &Path, target: &DiffTarget) -> anyhow::Result<Vec<ChangedFile>> {
    // The authoritative file list comes from `--name-status -z` (issue #99):
    // NUL-delimited records survive paths with spaces/newlines and are
    // immune to `diff.noprefix` config, because the status records carry
    // bare paths. An unparseable record is a hard error (exit 2), never a
    // silently skipped file.
    let mut status_cmd = Command::new("git");
    status_cmd
        .arg("-C")
        .arg(repo_root)
        .arg("-c")
        .arg("core.quotePath=false")
        .arg("diff")
        .arg("--name-status")
        .arg("-z")
        .arg("--no-color")
        .arg("--no-ext-diff")
        // Explicit prefixes so a user's diff.noprefix=true cannot corrupt
        // any prefixed output shape.
        .arg("--src-prefix=a/")
        .arg("--dst-prefix=b/");
    push_target_args(&mut status_cmd, target);
    let status_out = status_cmd
        .output()
        .context("failed to run git diff; is git installed?")?;
    if !status_out.status.success() {
        return Err(anyhow!(
            "git diff failed: {}",
            String::from_utf8_lossy(&status_out.stderr).trim()
        ));
    }
    // Strict decode: a lossy U+FFFD path would never resolve to content,
    // so the file would be reviewed as empty and silently pass (#167).
    // File content stays lossy; only the path list must round-trip.
    let status = String::from_utf8(status_out.stdout).map_err(|_| {
        anyhow!(
            "git diff names a changed path that is not valid UTF-8; furet cannot review it (rename the file to a UTF-8 name)"
        )
    })?;
    let paths = parse_name_status(&status)?;

    // Hunks and added lines come from the unified diff (used by rules and
    // the decision layer); same explicit prefixes, so the `+++ b/` parse
    // below is stable regardless of user config.
    let mut hunks_cmd = Command::new("git");
    hunks_cmd
        .arg("-C")
        .arg(repo_root)
        .arg("-c")
        .arg("core.quotePath=false")
        .arg("diff")
        // Zero context: added ranges must cover only truly added lines
        // (issue #102), not the default ±3 context lines around them.
        .arg("--unified=0")
        .arg("--no-color")
        .arg("--no-ext-diff")
        .arg("--src-prefix=a/")
        .arg("--dst-prefix=b/");
    push_target_args(&mut hunks_cmd, target);
    let hunks_out = hunks_cmd
        .output()
        .context("failed to run git diff; is git installed?")?;
    if !hunks_out.status.success() {
        return Err(anyhow!(
            "git diff failed: {}",
            String::from_utf8_lossy(&hunks_out.stderr).trim()
        ));
    }
    let hunks_by_path = parse_unified_diff(&String::from_utf8_lossy(&hunks_out.stdout))
        .into_iter()
        .map(|f| (f.path, f.hunks))
        .collect::<std::collections::BTreeMap<_, _>>();

    Ok(paths
        .into_iter()
        .map(|path| ChangedFile {
            hunks: hunks_by_path.get(&path).cloned().unwrap_or_default(),
            path,
        })
        .collect())
}

/// Append the target-specific revision arguments to a `git diff` command.
fn push_target_args(cmd: &mut Command, target: &DiffTarget) {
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
}

/// Resolve the repository root once via `git rev-parse --show-toplevel`
/// (issue #99). Failure is an environment error (exit 2 via main), never
/// a gate failure: a review outside a repo or with a broken git must not
/// be mistaken for a findings verdict.
pub fn repo_root() -> anyhow::Result<std::path::PathBuf> {
    let output = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .context("failed to run git rev-parse; is git installed?")?;
    if !output.status.success() {
        return Err(anyhow!(
            "not inside a git repository (git rev-parse --show-toplevel failed): {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let root = String::from_utf8(output.stdout.trim_ascii_end().to_vec())
        .map_err(|e| anyhow!("git rev-parse output is not UTF-8: {e}"))?;
    Ok(std::path::PathBuf::from(root))
}

/// Load the full content of a changed file for rule checking.
/// The working tree reads from disk; the staged target reads the index
/// content via `git show :0:path` (issue #99) so a staged change hidden
/// by a later unstaged edit is still reviewed, and the explicit stage
/// keeps a path like `1:foo.py` from naming stage 1 of `foo.py` (#167);
/// a range target reads the file at the reference commit via `git show`.
pub fn file_content(repo_root: &Path, target: &DiffTarget, path: &str) -> Option<String> {
    match target {
        // Lossy decode so files containing NUL bytes are still read as
        // text and reviewed, not silently skipped (issue #105).
        DiffTarget::WorkingTree => std::fs::read(repo_root.join(path))
            .ok()
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned()),
        DiffTarget::Staged => {
            let output = Command::new("git")
                .arg("-C")
                .arg(repo_root)
                .arg("show")
                .arg(format!(":0:{path}"))
                .output()
                .ok()?;
            if !output.status.success() {
                return None;
            }
            Some(String::from_utf8_lossy(&output.stdout).into_owned())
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
            Some(String::from_utf8_lossy(&output.stdout).into_owned())
        }
    }
}
