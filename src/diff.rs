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

/// Parse the `+start,count` (count defaults to 1) side of an `@@` header.
pub fn hunk_added_range(header: &str) -> Option<(u32, u32)> {
    let spec = header.split_whitespace().find(|t| t.starts_with('+'))?;
    let spec = spec.strip_prefix('+')?;
    let (start, count) = match spec.split_once(',') {
        Some((s, c)) => (s, c),
        // `@@ -5 +5 @@` — single-line hunk.
        None => (spec, "1"),
    };
    let start: u32 = start.parse().ok()?;
    let count: u32 = count.parse().ok()?;
    if count == 0 {
        return None;
    }
    Some((start, start.saturating_add(count).saturating_sub(1)))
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

/// Parse `git diff --name-status -z` output into changed-file paths
/// (destination side). Returns an error on any record that does not match
/// the status grammar — fail closed instead of skipping the file.
/// Deletions are skipped (no added content to review).
pub fn parse_name_status(output: &str) -> anyhow::Result<Vec<String>> {
    let mut paths = Vec::new();
    let mut tokens = output.split('\0').filter(|t| !t.is_empty());
    while let Some(status) = tokens.next() {
        let kind =
            status_kind(status).ok_or_else(|| anyhow!("unparseable diff header: {status:?}"))?;
        // Rename/copy records carry two paths (src, dst); all others one.
        match kind {
            'R' | 'C' => {
                let src = tokens.next().ok_or_else(|| {
                    anyhow!("unparseable diff header: rename record {status:?} has no paths")
                })?;
                let dst = tokens.next().ok_or_else(|| {
                    anyhow!("unparseable diff header: rename record {status:?} has one path")
                })?;
                let _ = src;
                if !dst.is_empty() {
                    paths.push(dst.to_string());
                }
            }
            'D' => {
                // Deleted file: consume its path, contribute nothing.
                if tokens.next().is_none() {
                    return Err(anyhow!(
                        "unparseable diff header: deletion record {status:?} has no path"
                    ));
                }
            }
            _ => {
                let path = tokens.next().ok_or_else(|| {
                    anyhow!("unparseable diff header: status record {status:?} has no path")
                })?;
                if !path.is_empty() {
                    paths.push(path.to_string());
                }
            }
        }
    }
    Ok(paths)
}

/// Validate a `-z` name-status token and return its status kind: one or
/// two uppercase letters optionally followed by a rename/copy score
/// (e.g. `M`, `AM`, `R100`).
fn status_kind(status: &str) -> Option<char> {
    let mut chars = status.chars();
    let kind = chars.next()?;
    if !kind.is_ascii_uppercase() {
        return None;
    }
    let rest = chars.as_str();
    let letters = rest.trim_end_matches(|c: char| c.is_ascii_digit());
    if !letters.chars().all(|c| c.is_ascii_uppercase()) || letters.len() > 1 {
        return None;
    }
    Some(kind)
}

/// Decode a C-quoted path as emitted by git for paths containing special
/// characters (`"..."` with `\ooo` octal bytes and standard escapes).
/// Unquoted input passes through unchanged.
fn unquote_c_path(raw: &str) -> String {
    let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        return raw.to_string();
    };
    let bytes = inner.as_bytes();
    let mut out = Vec::with_capacity(inner.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'\\' {
            out.push(bytes[i]);
            i += 1;
            continue;
        }
        i += 1;
        match bytes.get(i) {
            Some(b'a') => out.push(0x07),
            Some(b'b') => out.push(0x08),
            Some(b't') => out.push(b'\t'),
            Some(b'n') => out.push(b'\n'),
            Some(b'v') => out.push(0x0b),
            Some(b'f') => out.push(0x0c),
            Some(b'r') => out.push(b'\r'),
            Some(b'"') => out.push(b'"'),
            Some(b'\\') => out.push(b'\\'),
            Some(o @ b'0'..=b'7') => {
                // Up to three octal digits.
                let mut val = u32::from(o - b'0');
                let mut taken = 1;
                for d in bytes.get(i + 1..i + 3).unwrap_or_default() {
                    if let Some(v) = (*d as char).to_digit(8) {
                        val = val * 8 + v;
                        taken += 1;
                    } else {
                        break;
                    }
                }
                i += taken - 1;
                out.push(u8::try_from(val).unwrap_or(b'?'));
            }
            Some(other) => {
                out.push(b'\\');
                out.push(*other);
            }
            None => out.push(b'\\'),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Extract the destination path from a `+++ ` diff header line: strip the
/// pinned literal `b/` prefix (never `a/` — a real top-level `a/` dir
/// yields `+++ b/a/...`), exactly one trailing TAB that git appends after
/// the path, and C-quoting for special characters (issue #105).
pub fn dst_path_from_plus_line(line: &str) -> Option<String> {
    let raw = line.strip_prefix("+++ ")?;
    let raw = raw.strip_suffix('\t').unwrap_or(raw);
    if raw == "/dev/null" {
        return None;
    }
    let unquoted = unquote_c_path(raw);
    let path = unquoted.strip_prefix("b/").unwrap_or(&unquoted);
    if path.is_empty() {
        None
    } else {
        Some(path.to_string())
    }
}

/// Parse unified diff text into [`ChangedFile`] entries.
pub fn parse_unified_diff(diff: &str) -> Vec<ChangedFile> {
    let mut files: Vec<ChangedFile> = Vec::new();
    let mut current: Option<ChangedFile> = None;
    let mut in_hunk = false;
    for line in diff.lines() {
        // Hunk bodies only hold ' ', '+', '-' or '\' lines, so a `diff `
        // line is the unambiguous file boundary; `+++ ` is a header only
        // outside a hunk, since an added `++ x` line reads `+++ x` (#167).
        if line.starts_with("diff ") {
            in_hunk = false;
        } else if !in_hunk && line.starts_with("+++ ") {
            if let Some(prev) = current.take() {
                files.push(prev);
            }
            // `+++ /dev/null` marks a deleted file: `current` closes (None)
            // so hunks after the deletion are not misattributed.
            current = dst_path_from_plus_line(line).map(|path| ChangedFile {
                path,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_name_status_handles_spaces_non_ascii_renames_and_deletions() {
        // Arrange: NUL-delimited name-status output (forced explicit
        // prefixes; paths carry no a/ or b/ prefix in status records),
        // including a path with a space, a non-ASCII path, a rename and a
        // deletion (diff.noprefix users get the same bare-path shape).
        let output = "M\0src/my file.py\0A\0docs/r\u{e9}sum\u{e9}.md\0R100\0old name.rs\0new name.rs\0D\0src/gone.rs\0";
        // Act
        let paths = parse_name_status(output).unwrap();
        // Assert: deletions contribute nothing; renames attribute the new path.
        assert_eq!(
            paths,
            vec![
                "src/my file.py".to_string(),
                "docs/r\u{e9}sum\u{e9}.md".to_string(),
                "new name.rs".to_string(),
            ]
        );
    }

    #[test]
    fn dst_path_strips_only_literal_b_prefix_tab_and_c_quotes() {
        // Plain path, with and without the TAB git appends.
        assert_eq!(
            dst_path_from_plus_line("+++ b/src/a.rs"),
            Some("src/a.rs".to_string())
        );
        assert_eq!(
            dst_path_from_plus_line("+++ b/src/a.rs\t"),
            Some("src/a.rs".to_string())
        );
        // Real top-level a/ and b/ directories keep their prefixes: only
        // the literal pinned b/ is stripped, never a/ (issue #105).
        assert_eq!(
            dst_path_from_plus_line("+++ b/a/k.py"),
            Some("a/k.py".to_string())
        );
        assert_eq!(
            dst_path_from_plus_line("+++ b/b/k.py"),
            Some("b/k.py".to_string())
        );
        // Raw path with a space (quotePath=false), trailing TAB stripped.
        assert_eq!(
            dst_path_from_plus_line("+++ b/my file.txt\t"),
            Some("my file.txt".to_string())
        );
        // C-quoted tab and non-ASCII octal escapes decode to raw bytes.
        assert_eq!(
            dst_path_from_plus_line("+++ \"b/tab\\tfile.py\"\t"),
            Some("tab\tfile.py".to_string())
        );
        assert_eq!(
            dst_path_from_plus_line("+++ \"b/r\\303\\251sum\\303\\251.py\"\t"),
            Some("r\u{e9}sum\u{e9}.py".to_string())
        );
        // Deleted file: no destination path.
        assert_eq!(dst_path_from_plus_line("+++ /dev/null\t"), None);
    }

    #[test]
    fn parse_name_status_keeps_paths_verbatim_without_prefix_stripping() {
        // Arrange: real top-level a/ and b/ directories must not lose
        // their prefixes (issue #105 regression: strip_prefix_token
        // corrupted them into silent file_content misses).
        let output = "A\0a/k.py\0A\0b/k.py\0";
        // Act
        let paths = parse_name_status(output).unwrap();
        // Assert
        assert_eq!(paths, vec!["a/k.py".to_string(), "b/k.py".to_string()]);
    }

    #[test]
    fn parse_name_status_rejects_unparseable_header_instead_of_skipping() {
        // Arrange: a record whose status token is not a status grammar
        // match (a bare path, as if the stream was misaligned).
        let output = "M\0src/a.py\0src/suspicious-path-without-status.py\0";
        // Act + Assert: hard error (exit 2 upstream), never a silent skip.
        let err = parse_name_status(output).unwrap_err();
        assert!(err.to_string().contains("unparseable diff header"));
    }

    #[test]
    fn status_kind_rejects_non_status_tokens() {
        // Arrange: tokens that are not valid name-status kinds.
        // Act + Assert: `??` (untracked) and lowercase kinds are rejected
        // fail-closed rather than parsed as a status (pinning test for the
        // fixed behavior; see issue #106) while valid kinds still parse.
        assert_eq!(status_kind("??"), None);
        assert_eq!(status_kind("?"), None);
        assert_eq!(status_kind("m"), None);
        assert_eq!(status_kind("R100"), Some('R'));
        assert_eq!(status_kind("M"), Some('M'));
    }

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

    #[test]
    fn parse_unified_diff_closes_current_on_deleted_file() {
        // Arrange: a file with a hunk, then a deleted file, then another
        // file with a hunk. Without closing `current` on `+++ /dev/null`,
        // the third file's hunks would be attributed to the second path.
        let diff = "diff --git a/src/a.rs b/src/a.rs\n\
+++ b/src/a.rs\n\
@@ -1 +1,2 @@\n\
+let a = 1;\n\
diff --git a/src/b.rs b/src/b.rs\n\
--- a/src/b.rs\n\
+++ /dev/null\n\
@@ -1 +0,0 @@\n\
-gone\n\
diff --git a/src/c.rs b/src/c.rs\n\
--- a/src/c.rs\n\
+++ b/src/c.rs\n\
@@ -1 +1,2 @@\n\
+let c = 3;\n";
        // Act
        let files = parse_unified_diff(diff);
        // Assert
        assert_eq!(files.len(), 2);
        assert_eq!(files[0].path, "src/a.rs");
        assert_eq!(files[1].path, "src/c.rs");
        assert_eq!(files[1].hunks[0].added_lines, vec!["let c = 3;"]);
    }

    #[test]
    fn parse_unified_diff_pure_deletion_yields_no_entries() {
        // Arrange: only a deleted file in the diff.
        let diff = "diff --git a/src/b.rs b/src/b.rs\n\
deleted file mode 100644\n\
--- a/src/b.rs\n\
+++ /dev/null\n\
@@ -1 +0,0 @@\n\
-gone\n";
        // Act
        let files = parse_unified_diff(diff);
        // Assert: the deletion contributes no ChangedFile entries.
        assert!(files.is_empty());
    }

    #[test]
    fn parse_unified_diff_rename_block_attributes_hunk_to_new_path() {
        // Arrange: rename metadata lines fall through safely; the hunk
        // must be attributed to the new path from `+++ b/`.
        let diff = "diff --git a/src/old.rs b/src/new.rs\n\
similarity index 90%\n\
rename from src/old.rs\n\
rename to src/new.rs\n\
--- a/src/old.rs\n\
+++ b/src/new.rs\n\
@@ -1 +1,2 @@\n\
+let n = 1;\n";
        // Act
        let files = parse_unified_diff(diff);
        // Assert
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, "src/new.rs");
        assert_eq!(files[0].hunks[0].added_lines, vec!["let n = 1;"]);
    }

    #[test]
    fn parse_unified_diff_ignores_plus_header_shaped_lines_inside_a_hunk() {
        // Arrange: added content lines `++ /dev/null` and `++ b/other.py`
        // render as `+++ ...` inside hunk 1; hunk 2 must stay on app.py.
        let diff = "diff --git a/app.py b/app.py\n\
--- a/app.py\n\
+++ b/app.py\n\
@@ -2 +2,2 @@\n\
-x = 1\n\
+++ /dev/null\n\
+++ b/other.py\n\
@@ -12 +13 @@\n\
-y = 2\n\
+api_key = 1\n";
        // Act
        let files = parse_unified_diff(diff);
        // Assert: one file, both hunks, crafted lines kept as content.
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, "app.py");
        assert_eq!(files[0].hunks.len(), 2);
        assert_eq!(
            files[0].hunks[0].added_lines,
            vec!["++ /dev/null", "++ b/other.py"]
        );
        assert_eq!(files[0].hunks[1].added_lines, vec!["api_key = 1"]);
    }

    #[test]
    fn parse_unified_diff_diff_line_ends_hunk_before_next_header() {
        // Arrange: a hunk ends with an added line, then the next file's
        // headers follow; the `diff ` line must re-enable header parsing.
        let diff = "diff --git a/a.py b/a.py\n\
+++ b/a.py\n\
@@ -1 +1 @@\n\
+a = 1\n\
diff --git a/b.py b/b.py\n\
--- a/b.py\n\
+++ b/b.py\n\
@@ -1 +1 @@\n\
+b = 2\n";
        // Act
        let files = parse_unified_diff(diff);
        // Assert
        let paths: Vec<&str> = files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths, vec!["a.py", "b.py"]);
        assert_eq!(files[1].hunks[0].added_lines, vec!["b = 2"]);
    }
}

#[cfg(test)]
mod range_tests {
    use super::hunk_added_range;

    #[test]
    fn hunk_added_range_parses_start_count_and_single_line() {
        assert_eq!(hunk_added_range("@@ -1,3 +1,4 @@"), Some((1, 4)));
        assert_eq!(hunk_added_range("@@ -12 +42 @@"), Some((42, 42)));
        assert_eq!(hunk_added_range("@@ -1,3 +7,0 @@"), None);
        assert_eq!(hunk_added_range("+++ b/src/a.rs"), None);
    }
}
