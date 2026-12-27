// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Numeric sanity rules: percent/bps bounds and order-of-magnitude smells.

use super::{Rule, RuleMeta};
use crate::findings::{Confidence, Finding, Severity};
use crate::policy::Policy;
use regex::Regex;
use std::sync::LazyLock;

/// Extensions this family applies to.
fn applies_numeric(path: &str) -> bool {
    [".rs", ".ts", ".js", ".sol"]
        .iter()
        .any(|ext| path.ends_with(ext))
}

/// `identifier = 12345` style assignments (also `:=` and Go `:=`). The
/// optional `: type` suffix lets typed constants (`pub const MAX_FEE_BPS:
/// u16 = 15_000`, issue #114) capture the constant name in group 1
/// instead of the type name.
static ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(\w+)\s*(?::\s*[\w:<>]+)?\s*=\s*(-?\d[\d_]*)").expect("valid regex")
});

/// Integer literals with `_` separators allowed; `\b` keeps hex `0x…` out
/// (no word boundary between `x` and the first digit).
static INT_LITERAL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b\d[\d_]*\b").expect("valid regex"));

/// Split an identifier into lowercase whole words, treating `_` as a
/// separator and splitting before uppercase characters (camelCase).
fn split_words(identifier: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut start = 0usize;
    for (i, ch) in identifier.char_indices() {
        if ch == '_' {
            if start < i {
                words.push(&identifier[start..i]);
            }
            start = i + 1;
        } else if ch.is_uppercase()
            && i > 0
            && identifier[..i]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_lowercase())
        {
            words.push(&identifier[start..i]);
            start = i;
        }
    }
    if start < identifier.len() {
        words.push(&identifier[start..]);
    }
    words.into_iter().map(|w| w.to_ascii_lowercase()).collect()
}

/// Identifiers hinting at a percentage context (basis points, percent, rate).
/// Whole-word match so substrings inside unrelated identifiers (e.g. `rate`
/// inside `lastGenerated`) do not fire (issue #262).
fn is_percent_context(identifier: &str) -> bool {
    split_words(identifier)
        .iter()
        .any(|w| matches!(&**w, "bps" | "percent" | "pct" | "rate"))
}

/// Identifiers hinting at wei/decimals/token-supply contexts.
static TOKEN_CONTEXT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(wei|gwei|decimals|eth|ether)\b").expect("valid regex"));

/// Comment lines never provide token context (mentions in prose are noise).
fn is_comment(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with("//") || t.starts_with('#')
}

/// Stablecoin decimals constants pinned at 18: USDC and USDT use 6
/// decimals, so an 18-decimal stablecoin constant overstates balances by
/// 10^12 (issue #118 n5). Case-insensitive on the identifier.
static STABLECOIN_DECIMALS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(?:usdc|usdt)_?decimals\s*=\s*18\b").expect("valid regex"));

const BPS_MAX: i64 = 10_000;
const PERCENT_MAX: i64 = 100;
/// Plausibility band for literals near wei/decimals context: values at or
/// below LOW are wei-floor scale, values at or above HIGH are absurdly large.
/// The finding message states both limits; keep them in step.
const BAND_LOW: u128 = 100_000_000;
const BAND_HIGH: u128 = 1_000_000_000_000_000_000_000_000;

/// Lines of context (before and after) scanned for token/wei identifiers.
const MAGNITUDE_WINDOW: usize = 3;

/// Flag percent/bps assignments outside their valid bounds.
pub struct PercentBounds;

impl Rule for PercentBounds {
    fn meta(&self) -> &RuleMeta {
        static META: RuleMeta = RuleMeta {
            id: "num/percent-bounds",
            severity: Severity::Suggestion,
            confidence: Confidence::Certain,
            description: "Percent/bps/rate value outside its valid bounds",
            authority: "https://furet.sh/rules/num/percent-bounds",
            remediation: "check the units and bounds of the constant; see the linked authority",
        };
        &META
    }

    fn applies(&self, path: &str) -> bool {
        applies_numeric(path)
    }

    fn check(&self, path: &str, content: &str, _policy: &Policy) -> Vec<Finding> {
        let mut findings = Vec::new();
        for (i, line) in content.lines().enumerate() {
            for cap in ASSIGNMENT.captures_iter(line) {
                let id = cap.get(1).expect("group 1").as_str();
                let raw = cap.get(2).expect("group 2").as_str();
                // Skip values that overflow i64 (arbitrary-precision or
                // pathological literals); bounds checks only make sense
                // for representable numbers.
                let Ok(value): Result<i64, _> = raw.replace('_', "").parse() else {
                    continue;
                };
                if !is_percent_context(id) {
                    continue;
                }
                let lower = id.to_lowercase();
                // Physically impossible bps (> 10000 = 100%) stay an Issue;
                // percent > 100 and negative rates are only statistically
                // implausible, so they use the rule-level Suggestion
                // severity (issue #267).
                let (severity, msg) = if lower.contains("bps") && value > BPS_MAX {
                    (
                        Severity::Issue,
                        format!("{value} bps exceeds the {BPS_MAX} bps (= 100%) maximum"),
                    )
                } else if (lower.contains("percent") || lower.contains("pct"))
                    && value > PERCENT_MAX
                {
                    (
                        self.meta().severity,
                        format!("{value} percent exceeds the {PERCENT_MAX}% maximum"),
                    )
                } else if value < 0 {
                    (
                        self.meta().severity,
                        format!("{id} is assigned a negative rate value ({value})"),
                    )
                } else {
                    continue;
                };
                findings.push(Finding {
                    severity,
                    ..self.meta().finding(
                        path,
                        (i + 1) as u32,
                        format!("percent/bps variable `{id}` out of bounds: {msg}"),
                    )
                });
            }
        }
        findings
    }
}

/// Flag integer literals far from expected wei/decimals magnitudes.
pub struct ConstantOrderOfMagnitude;

impl Rule for ConstantOrderOfMagnitude {
    fn meta(&self) -> &RuleMeta {
        static META: RuleMeta = RuleMeta {
            id: "num/constant-order-of-magnitude",
            severity: Severity::Warning,
            confidence: Confidence::Medium,
            description: "Integer literal near wei/decimals context has a suspicious magnitude",
            authority: "https://furet.sh/rules/num/constant-order-of-magnitude",
            remediation: "check the units and bounds of the constant; see the linked authority",
        };
        &META
    }

    fn applies(&self, path: &str) -> bool {
        applies_numeric(path)
    }

    fn check(&self, path: &str, content: &str, _policy: &Policy) -> Vec<Finding> {
        let has_context: Vec<bool> = content
            .lines()
            .map(|l| !is_comment(l) && TOKEN_CONTEXT.is_match(l))
            .collect();
        let mut findings = Vec::new();
        for (i, line) in content.lines().enumerate() {
            // Lines that themselves name the token context (e.g. `decimals =
            // 18`) are context, not suspects; comments and such lines are
            // skipped to avoid noise.
            if has_context[i] || is_comment(line) {
                continue;
            }
            // Stablecoin decimals are checked before the context-window
            // scan: a lone `USDC_DECIMALS = 18` line carries no nearby
            // wei/decimals context, but the mismatch is self-evident.
            if STABLECOIN_DECIMALS.is_match(line) {
                findings.push(self.meta().finding(path,
                    (i + 1) as u32,
                    "stablecoin decimals constant set to 18: USDC and USDT use 6 decimals; an 18-decimal stablecoin constant overstates balances by 10^12".to_string(),
                ));
                continue;
            }
            let window_end = has_context.len().min(i + MAGNITUDE_WINDOW + 1);
            let near_context =
                has_context[i.saturating_sub(MAGNITUDE_WINDOW)..window_end].contains(&true);
            if !near_context {
                continue;
            }
            for literal in INT_LITERAL.find_iter(line) {
                // Skip float fragments (`1.5` — do not flag the `5`).
                if line[..literal.start()].ends_with('.') {
                    continue;
                }
                let digits = literal.as_str().replace('_', "");
                // Noise guard: literals with fewer than 5 digits are indices,
                // counts, or small constants (e.g. `42`), not order-of-
                // magnitude claims; skip them before the band check.
                if digits.len() < 5 {
                    continue;
                }
                // Skip values that overflow u128 (arbitrary-precision or
                // pathological literals) without flagging them.
                let Ok(value) = digits.parse::<u128>() else {
                    continue;
                };
                if value <= BAND_LOW || value >= BAND_HIGH {
                    findings.push(self.meta().finding(path,
                        (i + 1) as u32,
                        format!(
                            "integer literal {value} near a wei/decimals context falls outside the plausible band (10^8 to 10^24, exclusive); advisory only — verify the order of magnitude"
                        ),
                    ));
                }
            }
        }
        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tiny_wei_scale_literal_fires() {
        // Arrange: wei-floor literal next to a decimals declaration.
        let content = "uint8 public decimals = 18;\nuint256 public gasFloor = 5000000;\n";
        // Act
        let findings = ConstantOrderOfMagnitude.check("a.sol", content, &Policy::default());
        // Assert
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn absurd_large_literal_fires() {
        // Arrange: 1e35-scale literal near token context.
        let content = "uint8 public decimals = 18;\nuint256 public huge = 100000000000000000000000000000000000;\n";
        // Act
        let findings = ConstantOrderOfMagnitude.check("a.sol", content, &Policy::default());
        // Assert
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn magnitude_message_states_the_applied_band() {
        // Arrange: 10^22 is inside the band, 10^24 is its excluded end.
        let content = format!(
            "uint8 public decimals = 18;\nuint256 a = 1{};\nuint256 b = 1{};\n",
            "0".repeat(22),
            "0".repeat(24)
        );
        // Act
        let findings = ConstantOrderOfMagnitude.check("a.sol", &content, &Policy::default());
        // Assert: only 10^24 fires, and the message names that limit.
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, 3);
        let msg = &findings[0].message;
        assert!(msg.contains("(10^8 to 10^24, exclusive)"), "message: {msg}");
    }

    #[test]
    fn context_window_is_three_lines_each_way() {
        // Arrange: a literal with its context `gap` lines below or above, at
        // the top of the file and further down.
        let literal = format!("uint256 public gasFloor = 5{};\n", "0".repeat(6));
        let context = "uint8 public decimals = 18;\n";
        for lead in [0, 1, 10] {
            for (gap, expected) in [(3, 1), (4, 0)] {
                let (lead, between) = ("\n".repeat(lead), "\n".repeat(gap - 1));
                for content in [
                    format!("{lead}{literal}{between}{context}"),
                    format!("{lead}{context}{between}{literal}"),
                ] {
                    // Act
                    let findings =
                        ConstantOrderOfMagnitude.check("a.sol", &content, &Policy::default());
                    // Assert
                    assert_eq!(findings.len(), expected, "gap {gap}: {content:?}");
                }
            }
        }
    }

    #[test]
    fn typical_total_supply_does_not_fire() {
        // Arrange: 1e17 totalSupply near decimals is a plausible magnitude.
        let content =
            "uint256 public totalSupply = 100000000000000000;\nuint8 public decimals = 18;\n";
        // Act
        let findings = ConstantOrderOfMagnitude.check("a.sol", content, &Policy::default());
        // Assert
        assert!(findings.is_empty());
    }

    #[test]
    fn small_literal_near_token_context_does_not_fire() {
        // Arrange: a tiny literal (42) next to token context is noise, not a
        // magnitude claim; the sub-5-digit guard must skip it.
        let content = "uint8 public decimals = 18;\nuint256 public small = 42;\n";
        // Act
        let findings = ConstantOrderOfMagnitude.check("a.sol", content, &Policy::default());
        // Assert
        assert!(findings.is_empty());
    }

    #[test]
    fn rate_substring_of_unrelated_identifiers_does_not_match() {
        // Arrange: identifiers where `rate` only appears as a substring.
        // Act / Assert: whole-word compare must reject each.
        assert!(!is_percent_context("iterate"));
        assert!(!is_percent_context("lastGenerated"));
        assert!(!is_percent_context("ITERATE"));
    }

    #[test]
    fn camel_case_rate_words_still_match() {
        // Arrange: camelCase identifiers whose whole words include `rate`.
        // Act / Assert: split before uppercase keeps both matching.
        assert!(is_percent_context("rateLimit"));
        assert!(is_percent_context("firingRate"));
    }

    #[test]
    fn percent_bounds_severity_split_by_branch() {
        // Arrange: three in-context assignments, one per branch.
        let rule = PercentBounds;
        // Assemble lines at runtime so the source carries no literal
        // out-of-bounds assignment that this very rule would flag.
        let cases = [
            (
                format!(
                    "uint{}{} pu{}lic MAX_FEE_{}PS = 15_0{}{};",
                    '1', '6', 'b', 'B', '0', '0'
                ),
                Severity::Issue,
            ),
            (
                format!("uint{} pu{}lic feePercent = 1{}{};", '8', 'b', '5', '0'),
                Severity::Suggestion,
            ),
            (
                format!("int{} pu{}lic discountRate = -{};", '8', 'b', '5'),
                Severity::Suggestion,
            ),
        ];
        for (line, expected) in cases {
            // Act
            let findings = rule.check("a.sol", &line, &Policy::default());
            // Assert
            assert_eq!(findings.len(), 1);
            assert_eq!(findings[0].severity, expected, "for: {line}");
        }
    }

    #[test]
    fn overflow_u128_literal_is_skipped() {
        // Arrange: literal far beyond u128 range is skipped, not flagged.
        let content = "uint8 public decimals = 18;\nuint256 public x = 99999999999999999999999999999999999999999999999999999999999999999999999999999999;\n";
        // Act
        let findings = ConstantOrderOfMagnitude.check("a.sol", content, &Policy::default());
        // Assert
        assert!(findings.is_empty());
    }
}
