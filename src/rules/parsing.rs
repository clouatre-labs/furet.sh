// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Fail-open parsing rules: regex-based heuristics (documented as such)
//! that flag silent defaults after parse calls and permissive unknown arms.

use super::{Rule, RuleMeta};
use crate::findings::{Confidence, Finding, Origin, Severity};
use regex::Regex;
use std::sync::LazyLock;

/// Source extensions this family applies to (heuristic: text, C-like syntax).
fn is_source(path: &str) -> bool {
    [".rs", ".ts", ".mts", ".cts", ".js", ".mjs"]
        .iter()
        .any(|ext| path.ends_with(ext))
}

fn finding(meta: &RuleMeta, path: &str, line: u32, message: String) -> Finding {
    Finding {
        rule_id: meta.id.to_string(),
        severity: meta.severity,
        confidence: meta.confidence,
        file: path.to_string(),
        line,
        message,
        remediation: "handle the parse failure explicitly (propagate, reject, or log) instead of silently defaulting".to_string(),
        authority: meta.authority.to_string(),
        origin: Origin::Rule,
    }
}

/// Line looks like a parse/deserialize call.
static PARSE_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(parse|parseInt|parseFloat|from_str|fromStr|from_deserialize|deserialize|serde_json::from)\b")
        .expect("valid regex")
});

/// Silent-default fallback right after a parse call.
static SILENT_DEFAULT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"unwrap_or_default\(\)|\|\|\s*\{\}|\bcatch\s*(\(|\{)").expect("valid regex")
});

/// Permissive cast combined with an `or`-style fallback on a parse line.
static CAST_FALLBACK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bas\s+\w+.*unwrap_or\b|unwrap_or\b.*\bas\s+\w+").expect("valid regex")
});

/// Nullish-coalescing default combined with a permissive cast on one line.
static NULLISH_CAST: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\?\?.*\bas\s+\w+|\bas\s+\w+.*\?\?").expect("valid regex"));

/// Message for an unchecked `??` default combined with a permissive cast.
const NULLISH_CAST_MSG: &str =
    "an unchecked nullish default cast (the `??` default is not proven safe for this input)";
static UNKNOWN_PERMISSIVE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"_\s*=>\s*true\b|default\s*:[^;]*return\s+true\b|\belse\s*\{?\s*return\s+true\b")
        .expect("valid regex")
});

/// `default:` alone on its line — the arm body may follow on the next line.
static DEFAULT_ARM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*default\s*:\s*$").expect("valid regex"));

/// Window (lines) within which a permissive arm is considered related to a
/// parse/validate call — a crude same-function approximation.
const CONTEXT_WINDOW: usize = 15;

/// Flag parsing failures that silently produce a default value.
pub struct FailOpenCast;

impl Rule for FailOpenCast {
    fn meta(&self) -> &RuleMeta {
        static META: RuleMeta = RuleMeta {
            id: "parse/fail-open-cast",
            severity: Severity::Suggestion,
            confidence: Confidence::Medium,
            description: "Parsing failure silently falls back to a default value",
            authority: "https://furet.sh/rules/parse/fail-open-cast",
        };
        &META
    }

    fn applies(&self, path: &str) -> bool {
        is_source(path)
    }

    fn check(&self, path: &str, content: &str) -> Vec<Finding> {
        let mut findings = Vec::new();
        for (i, line) in content.lines().enumerate() {
            let kind = if PARSE_CALL.is_match(line) {
                if SILENT_DEFAULT.is_match(line) {
                    // The default value's safety is unknowable; state that.
                    Some("a silent default (the default is not proven safe for this input)")
                } else if CAST_FALLBACK.is_match(line) {
                    Some("a permissive cast fallback (the default is unchecked)")
                } else if NULLISH_CAST.is_match(line) {
                    Some(NULLISH_CAST_MSG)
                } else {
                    None
                }
            } else if NULLISH_CAST.is_match(line) {
                Some(NULLISH_CAST_MSG)
            } else {
                None
            };
            if let Some(kind) = kind {
                findings.push(finding(
                    self.meta(),
                    path,
                    (i + 1) as u32,
                    format!(
                        "parsing failure silently produces a default: this line falls back to {kind}"
                    ),
                ));
            }
        }
        findings
    }
}

/// Flag unknown-input arms that map to an enabled/live state.
pub struct UnknownToPermissive;

impl Rule for UnknownToPermissive {
    fn meta(&self) -> &RuleMeta {
        static META: RuleMeta = RuleMeta {
            id: "parse/unknown-to-permissive",
            severity: Severity::Warning,
            confidence: Confidence::Medium,
            description: "Unknown/unrecognized input maps to an enabled or live state",
            authority: "https://furet.sh/rules/parse/unknown-to-permissive",
        };
        &META
    }

    fn applies(&self, path: &str) -> bool {
        is_source(path)
    }

    fn check(&self, path: &str, content: &str) -> Vec<Finding> {
        let lines: Vec<&str> = content.lines().collect();
        let parse_lines: Vec<usize> = lines
            .iter()
            .enumerate()
            .filter_map(|(i, l)| {
                if PARSE_CALL.is_match(l) || is_validate_call(l) {
                    Some(i)
                } else {
                    None
                }
            })
            .collect();
        let mut findings = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            let permissive = UNKNOWN_PERMISSIVE.is_match(line)
                || (DEFAULT_ARM.is_match(line)
                    && lines
                        .get(i + 1)
                        .is_some_and(|next| next.contains("return true")));
            if !permissive {
                continue;
            }
            let near_parse = parse_lines.iter().any(|p| p.abs_diff(i) <= CONTEXT_WINDOW);
            if near_parse {
                findings.push(finding(
                    self.meta(),
                    path,
                    (i + 1) as u32,
                    "unknown input arm maps to an enabled/live/true state near a parse or validate call; unrecognized input should fail closed".to_string(),
                ));
            }
        }
        findings
    }
}

/// Additional validate-ish tokens accepted as context.
fn is_validate_call(line: &str) -> bool {
    line.contains("validate") || line.contains("Validate") || line.contains("is_valid")
}
