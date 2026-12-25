// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Unified diff text parsing into [`ChangedFile`] entries.

use super::parse::dst_path_from_plus_line;
use super::{ChangedFile, Hunk};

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
                    removed_lines: Vec::new(),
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
            } else if let Some(removed) = line.strip_prefix('-') {
                hunk.removed += 1;
                hunk.removed_lines.push(removed.to_string());
            }
        }
    }
    if let Some(last) = current.take() {
        files.push(last);
    }
    files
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
        assert_eq!(hunk.removed_lines, vec!["old line"]);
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
