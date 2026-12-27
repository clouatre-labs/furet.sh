// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Request state builder: diff shape plus capped, secret-redacted lines.

use super::{RiskArea, WORDING_VERSION};
use crate::diff::ChangedFile;
use crate::findings::Finding;
use serde_json::{Value, json};

/// Byte cap on redacted added-line content per file in the state payload.
const MAX_BYTES_PER_FILE: usize = 4 * 1024;
/// Byte cap on redacted added-line content across the whole payload.
const MAX_BYTES_TOTAL: usize = 32 * 1024;

const REDACTED: &str = "[redacted]";

/// Where a walk over a file's added lines stands. A public block (a
/// certificate) keeps its rows out of the shape check in `is_key_line`.
#[derive(PartialEq)]
enum Pem {
    Outside,
    PrivateKey,
    Public,
}

fn has_key_marker(line: &str, kind: &str) -> bool {
    line.contains(kind) && line.contains("PRIVATE KEY-----")
}

fn is_base64(line: &str) -> bool {
    let digits = line.trim().trim_end_matches('=');
    !digits.is_empty()
        && digits
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

/// A full PEM body row: base64 at the widths encoders wrap to (64 OpenSSL,
/// 70 OpenSSH, 76 MIME). Mixed case rules out hex digests and `////` rules.
fn is_body_row(line: &str) -> bool {
    is_base64(line)
        && (64..=76).contains(&line.trim().len())
        && line.bytes().any(|b| b.is_ascii_uppercase())
        && line.bytes().any(|b| b.is_ascii_lowercase())
}

/// Whether `lines[i]` belongs to a private key. Every line from a
/// `-----BEGIN ... PRIVATE KEY-----` marker through its END marker does; an
/// unterminated block runs to the end of the file, and a line holding both
/// markers (a JSON-embedded key) stands alone. The BEGIN line of a key
/// rotated in place is not an added line, so outside a block the shape
/// decides: a full body row, or the short last line after a row or before an
/// END marker.
fn is_key_line(lines: &[String], i: usize, pem: &mut Pem) -> bool {
    let line = &lines[i];
    if *pem == Pem::PrivateKey || has_key_marker(line, "-----BEGIN ") {
        *pem = if has_key_marker(line, "-----END ") {
            Pem::Outside
        } else {
            Pem::PrivateKey
        };
        return true;
    }
    if line.contains("-----END ") {
        *pem = Pem::Outside;
    } else if line.contains("-----BEGIN ") && !line.contains("PRIVATE KEY") {
        *pem = Pem::Public;
    }
    let ends_body = || {
        i.checked_sub(1).is_some_and(|p| is_body_row(&lines[p]))
            || lines
                .get(i + 1)
                .is_some_and(|next| has_key_marker(next, "-----END "))
    };
    *pem == Pem::Outside && (is_body_row(line) || is_base64(line) && ends_body())
}

/// Redact a hunk header (issue #105): the text after the second `@@` is an
/// line of the old file, which can hold a secret or be a key body row. In a
/// file with key lines, a lone base64 token can be a key's short last line.
fn redact_header(header: &str, file_has_key: bool) -> String {
    if let Some(context) = header.splitn(3, "@@").nth(2)
        && (is_body_row(context) || file_has_key && is_base64(context))
    {
        let range = &header[..header.len() - context.len()];
        return format!("{range} {REDACTED}");
    }
    crate::rules::secrets::redact_patterns(header)
}

/// Build the minimal request state: diff shape (paths, hunk headers, line
/// counts) plus capped, secret-redacted added lines per file — never raw
/// file contents. Files whose hunks retain no added lines degrade to the
/// metadata-only summary. Truncation from the byte caps is marked with a
/// boolean at the file and diff level.
pub fn build_state(files: &[ChangedFile], findings: &[Finding], risk_area: RiskArea) -> Value {
    let mut total_bytes = 0usize;
    let mut diff_truncated = false;
    let file_summaries: Vec<Value> = files
        .iter()
        .map(|f| {
            let added: usize = f.hunks.iter().map(|h| h.added).sum();
            let removed: usize = f.hunks.iter().map(|h| h.removed).sum();
            // Retained added lines: redacted, then byte-capped (4 KiB per
            // file, 32 KiB total). Redaction runs before any capping or
            // serialization; it is best-effort (Layer 0 patterns plus PEM
            // key lines), not a privacy boundary: use --no-model for
            // sensitive repos.
            let mut lines: Vec<String> = Vec::new();
            let mut file_bytes = 0usize;
            let mut truncated = false;
            let mut pem = Pem::Outside;
            let mut file_has_key = false;
            for hunk in &f.hunks {
                if pem == Pem::Public {
                    pem = Pem::Outside;
                }
                let mut capped = false;
                for (i, line) in hunk.added_lines.iter().enumerate() {
                    // A capped hunk is still walked: a key that begins in
                    // its unsent part can continue in the next hunk.
                    let is_key = is_key_line(&hunk.added_lines, i, &mut pem);
                    file_has_key |= is_key;
                    if capped {
                        continue;
                    }
                    let line = if is_key {
                        REDACTED.to_string()
                    } else {
                        crate::rules::secrets::redact_patterns(line)
                    };
                    let len = line.len();
                    if file_bytes + len > MAX_BYTES_PER_FILE || total_bytes + len > MAX_BYTES_TOTAL
                    {
                        truncated = true;
                        capped = true;
                        continue;
                    }
                    file_bytes += len;
                    total_bytes += len;
                    lines.push(line);
                }
            }
            diff_truncated |= truncated;
            let headers: Vec<String> = f
                .hunks
                .iter()
                .map(|h| redact_header(&h.header, file_has_key))
                .collect();
            let mut summary = json!({
                "path": f.path,
                "added": added,
                "removed": removed,
                "hunks": headers,
            });
            if !lines.is_empty() {
                summary["added_lines"] = json!(lines);
                summary["truncated"] = json!(truncated);
            }
            summary
        })
        .collect();
    json!({
        "diff": {
            "files": file_summaries,
            "truncated": diff_truncated,
        },
        "findings": findings,
        "context": {
            "file_count": files.len(),
            "risk_area": risk_area.as_str(),
            "wording_version": WORDING_VERSION,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decision::build_questions;

    #[test]
    fn state_and_questions_are_well_formed() {
        let files = vec![ChangedFile {
            path: "src/a.rs".into(),
            hunks: vec![crate::diff::Hunk {
                header: "@@ -1,3 +1,4 @@".into(),
                added: 4,
                removed: 1,
                added_lines: vec!["let x = 1;".into()],
                removed_lines: Vec::new(),
            }],
        }];
        let findings = vec![Finding {
            rule_id: "test/rule".into(),
            severity: crate::findings::Severity::Warning,
            confidence: crate::findings::Confidence::High,
            file: "src/a.rs".into(),
            line: 2,
            message: "m".into(),
            remediation: "r".into(),
            authority: "https://example.test".into(),
            origin: crate::findings::Origin::Rule,
        }];
        let state = build_state(&files, &findings, RiskArea::Money);
        assert_eq!(state["context"]["file_count"], 1);
        assert_eq!(state["context"]["risk_area"], "money");
        assert_eq!(state["context"]["wording_version"], WORDING_VERSION);
        assert_eq!(state["diff"]["files"][0]["path"], "src/a.rs");
        assert_eq!(state["diff"]["files"][0]["added"], 4);
        assert_eq!(state["findings"][0]["rule_id"], "test/rule");
        let questions = build_questions(&findings);
        assert_eq!(questions["needs_human"]["type"], "noul");
        assert!(questions.get("risk_area").is_none());
        assert!(questions.get("impact_severity").is_none());
        assert!(questions.get("blocker_confirm").is_none());
        // One keep/drop/escalate question per finding, quoting it.
        let q = &questions["finding_0"];
        assert_eq!(q["type"], "choice");
        let instructions = q["instructions"].as_str().unwrap();
        assert!(instructions.contains("test/rule"));
        assert!(instructions.contains("src/a.rs:2"));
        assert!(q["criteria"].get("keep").is_some());
        assert!(q["criteria"].get("drop").is_some());
        assert!(q["criteria"].get("escalate").is_some());
    }

    #[test]
    fn build_state_includes_capped_redacted_lines_and_marks_truncation() {
        // A secret-shaped token must not survive into the state payload.
        let secret_line = format!("{}{}", "ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0");
        let files = vec![ChangedFile {
            path: "src/a.rs".into(),
            hunks: vec![crate::diff::Hunk {
                header: "@@ -1,1 +1,2 @@".into(),
                added: 2,
                removed: 0,
                added_lines: vec![
                    "api_key = \"value\"".replace("value", &secret_line),
                    "let y = 2;".into(),
                ],
                removed_lines: Vec::new(),
            }],
        }];
        let state = build_state(&files, &[], RiskArea::None);
        let entry = &state["diff"]["files"][0];
        let lines: Vec<String> = entry["added_lines"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert!(lines.iter().all(|l| !l.contains(&secret_line)));
        assert!(lines[0].contains("[redacted]"));
        assert_eq!(lines[1], "let y = 2;");
        assert_eq!(entry["truncated"], false);
        assert_eq!(state["diff"]["truncated"], false);

        // Per-file byte cap: many long lines force truncation to be marked.
        let long_line = "x".repeat(200);
        let many = (0..100).map(|_| long_line.clone()).collect::<Vec<_>>();
        let big = vec![ChangedFile {
            path: "src/big.rs".into(),
            hunks: vec![crate::diff::Hunk {
                header: "@@ -1,1 +1,101 @@".into(),
                added: 100,
                removed: 0,
                added_lines: many,
                removed_lines: Vec::new(),
            }],
        }];
        let state = build_state(&big, &[], RiskArea::None);
        assert_eq!(state["diff"]["files"][0]["truncated"], true);
        assert_eq!(state["diff"]["truncated"], true);
        let total: usize = state["diff"]["files"][0]["added_lines"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().len())
            .sum();
        assert!(total <= 4 * 1024);
    }

    #[test]
    fn build_state_degrades_to_metadata_only_when_no_lines_retained() {
        let files = vec![ChangedFile {
            path: "src/b.rs".into(),
            hunks: vec![crate::diff::Hunk {
                header: "@@ -1,3 +1,3 @@".into(),
                added: 0,
                removed: 2,
                added_lines: Vec::new(),
                removed_lines: vec!["old a".into(), "old b".into()],
            }],
        }];
        let state = build_state(&files, &[], RiskArea::None);
        let entry = &state["diff"]["files"][0];
        assert!(entry.get("added_lines").is_none());
        assert_eq!(entry["removed"], 2);
        assert_eq!(state["diff"]["truncated"], false);
    }

    #[test]
    fn build_state_never_serializes_removed_lines() {
        // removed_lines stays internal to rule invocation: no removed-line
        // text and no `removed_lines` key may leak into the payload.
        let files = vec![ChangedFile {
            path: ".github/workflows/w.yml".into(),
            hunks: vec![crate::diff::Hunk {
                header: "@@ -3,2 +3,0 @@".into(),
                added: 0,
                removed: 2,
                added_lines: Vec::new(),
                removed_lines: vec![
                    "    permissions:".to_string(),
                    "      pull-requests: write".to_string(),
                ],
            }],
        }];
        // Act
        let state = build_state(&files, &[], RiskArea::None);
        let payload = serde_json::to_string(&state).unwrap();
        // Assert
        assert!(!payload.contains("removed_lines"), "payload: {payload}");
        assert!(
            !payload.contains("pull-requests: write"),
            "payload: {payload}"
        );
    }

    #[test]
    fn redact_patterns_replaces_secret_shaped_tokens() {
        // Built at runtime so no literal secret-shaped token lands in
        // source (secret-scan hooks would flag it).
        let pat = format!("ghp_{}", "A".repeat(36));
        let text = format!("{pat} and password = \"hunter2hunter2\"");
        let out = crate::rules::secrets::redact_patterns(&text);
        assert!(!out.contains(&pat));
        assert!(!out.contains("hunter2hunter2"));
        assert!(out.contains("[redacted]"));
    }

    #[test]
    fn build_state_redacts_hunk_headers_before_the_payload() {
        // Arrange: a hunk header carrying a secret-shaped funcname context
        // (the git @@ line can include unchanged file text).
        let pat = format!("ghp_{}", "A".repeat(36));
        let file = ChangedFile {
            path: "src/a.py".into(),
            hunks: vec![crate::diff::Hunk {
                header: format!("@@ -1 +1 @@ def load({pat})"),
                added: 1,
                removed: 0,
                added_lines: vec!["let x = 1;".to_string()],
                removed_lines: Vec::new(),
            }],
        };
        // Act
        let state = build_state(&[file], &[], RiskArea::None);
        let headers = state["diff"]["files"][0]["hunks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect::<Vec<_>>();
        // Assert: secret redacted, header shape intact.
        assert!(!headers.iter().any(|h| h.contains(&pat)));
        assert!(headers.iter().any(|h| h.contains("[redacted]")));
        assert!(headers[0].starts_with("@@ -1 +1 @@"));
    }

    /// PEM markers and a fake base64 body, built at runtime so no literal
    /// key block lands in source (secret-scan hooks would flag it).
    fn pem_parts() -> (String, String, Vec<String>) {
        let begin = format!("-----BEGIN RSA {}-----", "PRIVATE KEY");
        let end = format!("-----END RSA {}-----", "PRIVATE KEY");
        let body = (0..3)
            .map(|i| format!("MIIC{i}{}", "Qk".repeat(30)))
            .collect();
        (begin, end, body)
    }

    fn hunk(lines: Vec<String>) -> crate::diff::Hunk {
        crate::diff::Hunk {
            header: "@@ -0,0 +1 @@".into(),
            added: lines.len(),
            removed: 0,
            added_lines: lines,
            removed_lines: Vec::new(),
        }
    }

    #[test]
    fn build_state_redacts_every_pem_key_body_line() {
        // Arrange: a terminated key block between two ordinary lines.
        let (begin, end, body) = pem_parts();
        let mut lines = vec!["let a = 1;".to_string(), begin];
        lines.extend(body.iter().cloned());
        lines.extend([end, "let b = 2;".to_string()]);
        let file = ChangedFile {
            path: "keys/id_rsa".into(),
            hunks: vec![hunk(lines)],
        };
        // Act: serialize the full request state, as sent.
        let state = build_state(&[file], &[], RiskArea::None);
        let sent = state.to_string();
        // Assert: no body line leaves; context outside the block survives.
        assert!(body.iter().all(|b| !sent.contains(b.as_str())));
        let kept = &state["diff"]["files"][0]["added_lines"];
        assert_eq!(kept[0], "let a = 1;");
        assert_eq!(kept[6], "let b = 2;");
    }

    #[test]
    fn build_state_redacts_unterminated_pem_block_to_end_of_file_only() {
        // Arrange: BEGIN with no END, body split across two hunks, and a
        // second file that must not inherit the open-block state.
        let (begin, _, body) = pem_parts();
        let key_file = ChangedFile {
            path: "keys/a.pem".into(),
            hunks: vec![hunk(vec![begin, body[0].clone()]), hunk(body[1..].to_vec())],
        };
        let next_file = ChangedFile {
            path: "src/b.rs".into(),
            hunks: vec![hunk(vec!["let c = 3;".to_string()])],
        };
        // Act
        let state = build_state(&[key_file, next_file], &[], RiskArea::None);
        let sent = state.to_string();
        // Assert
        assert!(body.iter().all(|b| !sent.contains(b.as_str())));
        assert_eq!(state["diff"]["files"][1]["added_lines"][0], "let c = 3;");
    }

    /// Serialize the state of one file whose hunks add the given lines.
    fn sent(hunks: Vec<Vec<String>>) -> Value {
        let file = ChangedFile {
            path: "keys/id".into(),
            hunks: hunks.into_iter().map(hunk).collect(),
        };
        build_state(&[file], &[], RiskArea::None)["diff"]["files"][0].take()
    }

    #[test]
    fn build_state_redacts_key_rows_without_a_begin_line() {
        // Arrange: rotated bodies whose BEGIN line is not an added line.
        let (_, end, _) = pem_parts();
        let row = |width: usize| "MIICfake".repeat(10)[..width].to_string();
        let tail = "Zm9v+A==".to_string();
        let cases = [
            ("one row", vec![row(64)]),
            ("rows and short tail", vec![row(64), row(64), tail.clone()]),
            ("OpenSSH width, indented", vec![format!("    {}", row(70))]),
            ("MIME width", vec![row(76), tail.clone()]),
            ("tail before an orphan END", vec![tail, end.clone()]),
        ];
        for (name, lines) in cases {
            // Act
            let kept = sent(vec![lines.clone()])["added_lines"].take();
            // Assert: every line but the END marker is redacted.
            for (line, kept) in lines.iter().zip(kept.as_array().unwrap()) {
                let want = if *line == end { line } else { "[redacted]" };
                assert_eq!(kept, want, "{name}");
            }
        }
    }

    #[test]
    fn build_state_follows_key_markers_past_the_byte_cap() {
        // Arrange: the cap stops the first hunk before BEGIN; the next hunk
        // holds the body, too narrow to be recognized by its shape alone.
        let (begin, end, _) = pem_parts();
        let body = "MIICfake".repeat(6);
        // Act
        let file = sent(vec![
            vec!["x".repeat(5000), begin],
            vec![body, end, "let d = 4;".to_string()],
        ]);
        // Assert
        let want = json!(["[redacted]", "[redacted]", "let d = 4;"]);
        assert_eq!(file["added_lines"], want);
        assert_eq!(file["truncated"], true);
    }

    #[test]
    fn build_state_sends_ordinary_base64_like_lines_verbatim() {
        // Arrange: hashes, identifiers, a comment rule, and a public PEM block.
        let row = "MIICfake".repeat(8);
        let lines = vec![
            "dGhpc0lzU2hvcnQ=".to_string(),
            "0123456789abcdef".repeat(4),
            "/".repeat(70),
            format!("{}_id", &row[..61]),
            "-----BEGIN CERTIFICATE-----".to_string(),
            row,
            "Zm9v".to_string(),
            "-----END CERTIFICATE-----".to_string(),
        ];
        // Act
        let file = sent(vec![lines.clone()]);
        // Assert
        assert_eq!(file["added_lines"], json!(lines));
    }

    #[test]
    fn build_state_redacts_key_text_in_the_hunk_header_context() {
        // Arrange: git quotes the last unchanged or removed line that starts
        // with a letter, which can be a body row or the short last line.
        let row = "MIICfake".repeat(8);
        let plain = "let e = 5;";
        let cases = [
            ("body row", row.as_str(), plain, "[redacted]"),
            ("last line, key in file", "Zm9v+A==", &row, "[redacted]"),
            ("code, key in file", "fn main() {", &row, "fn main() {"),
            ("word, no key in file", "Overview", plain, "Overview"),
        ];
        for (name, context, added, want) in cases {
            let mut later = hunk(vec!["let f = 6;".to_string()]);
            later.header = format!("@@ -9 +9 @@ {context}");
            let file = ChangedFile {
                path: "keys/id".into(),
                hunks: vec![hunk(vec![added.to_string()]), later],
            };
            // Act
            let state = build_state(&[file], &[], RiskArea::None);
            // Assert
            let header = &state["diff"]["files"][0]["hunks"][1];
            assert_eq!(*header, format!("@@ -9 +9 @@ {want}"), "{name}");
        }
    }
}
