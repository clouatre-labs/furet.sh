// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Fail-open parsing rules: regex-based heuristics (documented as such)
//! that flag silent defaults after parse calls and permissive unknown arms.

use super::{Rule, RuleMeta};
use crate::findings::{Confidence, Finding, Severity};
use crate::policy::Policy;
use regex::Regex;
use std::sync::LazyLock;

/// Source extensions this family applies to (heuristic: text, C-like syntax).
fn is_source(path: &str) -> bool {
    [".rs", ".ts", ".tsx", ".mts", ".cts", ".js", ".mjs", ".py"]
        .iter()
        .any(|ext| path.ends_with(ext))
}

/// Line looks like a parse/deserialize call.
static PARSE_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(parse|parseInt|parseFloat|from_str|fromStr|from_deserialize|deserialize|serde_json::from)\b")
        .expect("valid regex")
});

/// Silent-default fallback right after a parse call. The MAX shapes are
/// dot-tolerant (`Number.MAX_SAFE_INTEGER`, `u32::MAX`) and drop the
/// trailing boundary so `MAX_RETRIES`-style identifiers also match
/// (issue #118 p1/p2).
static SILENT_DEFAULT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"unwrap_or_default\(\)|\|\|\s*\{\}|\bcatch\s*(\(|\{)",
        r"|unwrap_or\(\s*[\w.:]*MAX",
        r"|\|\|\s*[\w.:]*MAX",
        r"|\|\|\s*\d[\d_]{4,}"
    ))
    .expect("valid regex")
});

/// Bare `catch`/`except` on its own line — the handler body follows
/// (issue #118 p3/p6).
static CATCH_LINE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(catch|except)\b").expect("valid regex"));

/// Permissive default evidence on a catch-handler line: a MAX-shaped
/// identifier or a 5+-digit literal after `return`.
static PERMISSIVE_DEFAULT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bMAX|\b\d[\d_]{4,}").expect("valid regex"));

/// Window (lines) within which a catch handler is considered related to a
/// preceding parse call.
const CATCH_WINDOW: usize = 10;

/// Window (lines) after the catch line scanned for the handler's default.
const CATCH_LOOKAHEAD: usize = 3;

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
    Regex::new(concat!(
        r"_\s*=>\s*true\b",
        // Case-sensitive PascalCase arms (issue #118 p4); lowercase
        // variants are deliberately excluded (substring traps).
        r"|_\s*=>\s*(Live|Enabled|Active|On)\b",
        r"|default\s*:[^;]*return\s+(true|Live|Enabled|Active|On)\b",
        r"|\belse\s*\{?\s*return\s+(true|Live|Enabled|Active|On)\b"
    ))
    .expect("valid regex")
});

/// `default:` alone on its line — the arm body may follow on the next line.
static DEFAULT_ARM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*default\s*:\s*$").expect("valid regex"));

/// Permissive return body accepted after a bare `default:` arm.
static PERMISSIVE_RETURN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\breturn\s+(true|Live|Enabled|Active|On)\b").expect("valid regex")
});

/// Window (lines) within which a permissive arm is considered related to a
/// parse/validate call — a crude same-function approximation.
const CONTEXT_WINDOW: usize = 15;

/// Flag parsing failures that silently produce a default value.
pub struct FailOpenCast;

/// Catch-handler lookahead (issue #118 p3): the catch line must sit within
/// `CATCH_WINDOW` lines after a parse call, and a following line within
/// `CATCH_LOOKAHEAD` lines must return a permissive default; any `throw`
/// on the catch line or in the lookahead means the handler fails closed.
fn catch_fallback(lines: &[&str], i: usize, last_parse: Option<usize>) -> bool {
    match last_parse {
        Some(p) if i - p <= CATCH_WINDOW => {}
        _ => return false,
    }
    if lines[i].contains("throw") {
        return false;
    }
    for next in lines.iter().skip(i + 1).take(CATCH_LOOKAHEAD) {
        if next.contains("throw") {
            return false;
        }
        if next.contains("return") && PERMISSIVE_DEFAULT.is_match(next) {
            return true;
        }
    }
    false
}

impl Rule for FailOpenCast {
    fn meta(&self) -> &RuleMeta {
        static META: RuleMeta = RuleMeta {
            id: "parse/fail-open-cast",
            severity: Severity::Suggestion,
            confidence: Confidence::Medium,
            description: "Parsing failure silently falls back to a default value",
            authority: "https://furet.sh/rules/parse/fail-open-cast",
            remediation: "handle the parse failure explicitly (propagate, reject, or log) instead of silently defaulting",
        };
        &META
    }

    fn applies(&self, path: &str) -> bool {
        is_source(path)
    }

    fn check(&self, path: &str, content: &str, _policy: &Policy) -> Vec<Finding> {
        let lines: Vec<&str> = content.lines().collect();
        let mut findings = Vec::new();
        let mut last_parse: Option<usize> = None;
        for (i, line) in lines.iter().enumerate() {
            let kind = if PARSE_CALL.is_match(line) {
                last_parse = Some(i);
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
            } else if CATCH_LINE.is_match(line) && catch_fallback(&lines, i, last_parse) {
                Some(
                    "a catch handler that swallows a parse failure and returns a permissive default",
                )
            } else {
                None
            };
            if let Some(kind) = kind {
                findings.push(self.meta().finding(path,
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
            remediation: "handle the parse failure explicitly (propagate, reject, or log) instead of silently defaulting",
        };
        &META
    }

    fn applies(&self, path: &str) -> bool {
        is_source(path)
    }

    fn check(&self, path: &str, content: &str, _policy: &Policy) -> Vec<Finding> {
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
                        .is_some_and(|next| PERMISSIVE_RETURN.is_match(next)));
            if !permissive {
                continue;
            }
            let near_parse = parse_lines.iter().any(|p| p.abs_diff(i) <= CONTEXT_WINDOW);
            if near_parse {
                findings.push(self.meta().finding(path,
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
