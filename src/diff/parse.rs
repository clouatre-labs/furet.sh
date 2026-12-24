// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! `--name-status -z` parsing: the authoritative changed-file list.

use anyhow::anyhow;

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
}
