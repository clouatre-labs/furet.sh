// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Minimal git plumbing via `git diff` (no git2 dependency in M0).

mod parse;
mod unified;

pub use parse::{dst_path_from_plus_line, parse_raw};
pub use unified::{hunk_added_range, parse_unified_diff};

use anyhow::{Context, Ok, anyhow};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{ChildStdin, ChildStdout, Command, Stdio};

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

/// Run `git diff` for the target and parse the unified diff: each changed
/// file with its destination blob id (all zeros for an unstaged edit).
pub fn changed_files(
    repo_root: &Path,
    target: &DiffTarget,
) -> anyhow::Result<Vec<(ChangedFile, String)>> {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(repo_root).args([
        "-c",
        "core.quotePath=false",
        "diff",
        // The authoritative file list comes from `--raw -z` (issue #99):
        // NUL-delimited records survive paths with spaces/newlines and are
        // immune to `diff.noprefix` config, because they carry bare paths.
        // An unparseable record is a hard error (exit 2), never a silently
        // skipped file.
        "--raw",
        "--no-abbrev",
        "-z",
        // Hunks and added lines come from the patch in the same output
        // (used by rules and the decision layer). Zero context: added
        // ranges must cover only truly added lines (issue #102), not the
        // default ±3 context lines around them.
        "--patch",
        "--unified=0",
        // Override diff.interHunkContext, which would merge hunks across
        // untouched lines (#305).
        "--inter-hunk-context=0",
        "--no-color",
        "--no-ext-diff",
        // Diff raw content: a textconv driver that changes line counts would
        // shift the hunk ranges and hide findings (#287).
        "--no-textconv",
        // Explicit prefixes keep the `+++ b/` parse stable regardless of
        // user config such as diff.noprefix=true.
        "--src-prefix=a/",
        "--dst-prefix=b/",
    ]);
    match target {
        DiffTarget::WorkingTree => cmd.arg("HEAD"),
        DiffTarget::Staged => cmd.arg("--cached"),
        DiffTarget::Range { base, reference } => cmd.arg(format!("{base}...{reference}")),
    };
    // End the revisions so none can be read as a file name (#288).
    cmd.arg("--");
    let out = cmd
        .output()
        .context("failed to run git diff; is git installed?")?;
    if !out.status.success() {
        return Err(anyhow!(
            "git diff failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    // An empty NUL-terminated field separates the raw records from the
    // patch; paths are never empty, so the first `\0\0` is that boundary.
    let end = out.stdout.windows(2).position(|w| w == b"\0\0");
    let (raw, patch) = out.stdout.split_at(end.unwrap_or(out.stdout.len()));
    // Strict decode: a lossy U+FFFD path would never resolve to content,
    // so the file would be reviewed as empty and silently pass (#167).
    // File content stays lossy; only the path list must round-trip.
    let raw = std::str::from_utf8(raw).map_err(|_| {
        anyhow!(
            "git diff names a changed path that is not valid UTF-8; furet cannot review it (rename the file to a UTF-8 name)"
        )
    })?;
    let paths = parse_raw(raw)?;
    let patch = String::from_utf8_lossy(patch);
    let hunks_by_path = parse_unified_diff(patch.trim_start_matches('\0'))
        .into_iter()
        .map(|f| (f.path, f.hunks))
        .collect::<std::collections::BTreeMap<_, _>>();

    Ok(paths
        .into_iter()
        .map(|(path, oid)| {
            let hunks = hunks_by_path.get(&path).cloned().unwrap_or_default();
            (ChangedFile { path, hunks }, oid)
        })
        .collect())
}

/// `git -C dir`. With GIT_DIR alone, git takes the directory it runs in for the
/// repository root; that holds only for the cwd, so elsewhere git discovers
/// the repository from `dir` (#346).
pub(crate) fn git_in(dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(dir);
    if dir != Path::new(".") && std::env::var_os("GIT_WORK_TREE").is_none() {
        cmd.env_remove("GIT_DIR");
    }
    cmd
}

/// Resolve the root of the repository containing `dir` via `git rev-parse --show-toplevel`
/// (issue #99). Failure is an environment error (exit 2 via main), never
/// a gate failure: a review outside a repo or with a broken git must not
/// be mistaken for a findings verdict.
pub fn repo_root(dir: &Path) -> anyhow::Result<PathBuf> {
    let output = git_in(dir)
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
    Ok(PathBuf::from(root))
}

/// Full content of changed files for rule checking. The working tree reads
/// from disk; staged and range targets read the diff's destination blobs by
/// object id through one `git cat-file --batch` process, so a staged change
/// hidden by a later unstaged edit is still reviewed (issue #99) and no
/// path is ever parsed as a revision (#167).
pub enum Contents {
    Disk(PathBuf),
    Blobs(ChildStdin, BufReader<ChildStdout>),
}

impl Contents {
    pub fn open(repo_root: &Path, target: &DiffTarget) -> anyhow::Result<Self> {
        if matches!(target, DiffTarget::WorkingTree) {
            return Ok(Self::Disk(repo_root.to_path_buf()));
        }
        let mut child = Command::new("git")
            .arg("-C")
            .arg(repo_root)
            .args(["cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context("failed to run git cat-file; is git installed?")?;
        let stdin = child.stdin.take().context("git cat-file stdin")?;
        let stdout = child.stdout.take().context("git cat-file stdout")?;
        Ok(Self::Blobs(stdin, BufReader::new(stdout)))
    }

    /// Content of one changed file, decoded lossily so files containing NUL
    /// bytes are still reviewed (issue #105). Empty when there is none to
    /// read: a submodule, or a file unreadable on disk.
    pub fn read(&mut self, path: &str, oid: &str) -> anyhow::Result<String> {
        let bytes = match self {
            // Asking for a submodule's commit would make a partial clone try
            // to fetch it, and die (#278).
            Self::Blobs(..) if oid.is_empty() => Vec::new(),
            Self::Disk(root) => {
                let path = root.join(path);
                // A symlink's content is its target text, as in its blob; its
                // target may lie outside the repository or never end (#289).
                std::fs::read_link(&path)
                    .map(|target| target.into_os_string().into_encoded_bytes())
                    .or_else(|_| std::fs::read(&path))
                    .unwrap_or_default()
            }
            Self::Blobs(stdin, stdout) => {
                stdin.write_all(format!("{oid}\n").as_bytes())?;
                let mut header = String::new();
                stdout.read_line(&mut header)?;
                // `<oid> <type> <size>` then the payload and a newline; an
                // unmerged path has an all-zero id, which is `missing`.
                match header.split_whitespace().collect::<Vec<_>>()[..] {
                    [_, "missing"] => Vec::new(),
                    [_, _, size] => {
                        let mut buf = vec![0; size.parse::<usize>()? + 1];
                        stdout.read_exact(&mut buf)?;
                        buf.pop();
                        buf
                    }
                    _ => return Err(anyhow!("git cat-file failed on {path:?}: {header:?}")),
                }
            }
        };
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }
}
