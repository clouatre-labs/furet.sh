// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Policy table: built-in defaults or a versioned `furet.toml`
//! (SPEC §8.3, §10), plus the verdict gate (SPEC §8).

mod parse;

#[cfg(test)]
mod gate;

pub use parse::{load, parse_toml};

use crate::decision::{Choice, DecisionAnswers, RiskArea};
use crate::findings::{Finding, Severity};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

/// Review verdict from the deterministic `[risk]` rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Approve,
    RequestChanges,
    NeedsHuman,
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Verdict::Approve => "APPROVE",
            Verdict::RequestChanges => "REQUEST_CHANGES",
            Verdict::NeedsHuman => "NEEDS_HUMAN",
        })
    }
}

impl Verdict {
    /// The snake_case spelling used in `furet.report/v1` JSON and the
    /// telemetry row's `verdict` field (issue #216).
    pub fn as_str(&self) -> &'static str {
        match self {
            Verdict::Approve => "approve",
            Verdict::RequestChanges => "request_changes",
            Verdict::NeedsHuman => "needs_human",
        }
    }
}

/// Risk-area routing rule (SPEC §8.3 `[risk]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskRule {
    pub verdict: Verdict,
    pub min_severity: Severity,
}

/// Effective review policy.
#[derive(Debug, Clone, Serialize)]
pub struct Policy {
    /// Policy table version; only version 1 is supported.
    pub version: u32,
    /// Lowest severity that makes `furet` exit non-zero.
    pub fail_on: Severity,
    /// Per-risk-area verdict routing.
    pub risk: BTreeMap<String, RiskRule>,
    /// Protected environment names from `[environments]` (`wf/env-mismatch`).
    pub protected_environments: Vec<String>,
    /// Where this policy was loaded from.
    pub source: String,
}

impl Default for Policy {
    fn default() -> Self {
        let rule = RiskRule {
            verdict: Verdict::RequestChanges,
            min_severity: Severity::Warning,
        };
        Self {
            version: 1,
            fail_on: Severity::Issue,
            risk: BTreeMap::from([("money".into(), rule.clone()), ("auth".into(), rule)]),
            protected_environments: Vec::new(),
            source: "built-in defaults".to_string(),
        }
    }
}

impl Policy {
    /// Gate the findings: a `[risk]` rule for `risk_area` with a finding
    /// at/above its `min_severity` yields that rule's verdict, otherwise
    /// `Approve`. Layer 1 is advisory (issue #266): `answers` never change
    /// the findings or the verdict. The second value counts the `drop`
    /// answers aimed at `Severity::Issue` findings, which the severity
    /// floor would reject (issue #101), so the report can show them.
    pub fn apply_gate(
        &self,
        findings: &[Finding],
        risk_area: RiskArea,
        answers: Option<&DecisionAnswers>,
    ) -> (Verdict, usize) {
        let rejected_drops = match answers {
            Some(a) if a.finding_decisions.len() == findings.len() => findings
                .iter()
                .zip(&a.finding_decisions)
                .filter(|(f, d)| f.severity == Severity::Issue && d.choice == Choice::Drop)
                .count(),
            _ => 0,
        };
        let verdict = match self.risk.get(risk_area.as_str()) {
            Some(rule) if findings.iter().any(|f| f.severity >= rule.min_severity) => rule.verdict,
            _ => Verdict::Approve,
        };
        (verdict, rejected_drops)
    }
}

/// The `Decision:` summary line for the report (SPEC §9 report format).
/// When any finding decision carries a probability margin, the minimum
/// margin is carried between `needs_human` and the verdict arrow; with no
/// margins the line stays byte-identical to the pre-margin format.
pub fn decision_line(risk_area: RiskArea, answers: &DecisionAnswers, verdict: Verdict) -> String {
    let min_margin = answers
        .finding_decisions
        .iter()
        .filter_map(|d| d.margin)
        .fold(f64::INFINITY, f64::min);
    let margin_segment = if min_margin.is_finite() {
        format!(" · min_margin={:.3}", min_margin)
    } else {
        String::new()
    };
    format!(
        "Decision: risk_area={} · needs_human={:.2}{} → verdict: {}",
        risk_area.as_str(),
        answers.needs_human,
        margin_segment,
        verdict,
    )
}
