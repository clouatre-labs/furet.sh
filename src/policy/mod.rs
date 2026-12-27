// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Policy table: built-in defaults or a versioned `furet.toml`
//! (SPEC §8.3, §10), plus the verdict gate (SPEC §8).

mod parse;

#[cfg(test)]
mod gate;

pub use parse::{load, parse_toml};

use crate::decision::{DecisionAnswers, RiskArea};
use crate::findings::{Finding, Severity};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

/// Review verdict after merging Layer 0 findings with Layer 1 answers.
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
    /// Keep-probability above which a diff needs a human (SPEC §8.3).
    pub needs_human_threshold: f64,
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
            needs_human_threshold: 0.65,
            risk: BTreeMap::from([("money".into(), rule.clone()), ("auth".into(), rule)]),
            protected_environments: Vec::new(),
            source: "built-in defaults".to_string(),
        }
    }
}

impl Policy {
    /// Merge Layer 0 findings with deterministic `risk_area` and optional
    /// Layer 1 answers. Layer 1 is advisory (issue #266): the model's
    /// answers are displayed and recorded but never change the findings
    /// or the verdict, so the model can never block. Returns the verdict
    /// and the number of rejected `drop` decisions (drops aimed at
    /// `Severity::Issue` findings, which the severity floor would keep —
    /// issue #101). The caller surfaces the count in the report so a
    /// rejected drop is never invisible.
    ///
    /// Merge rules:
    /// 1. Per-finding answers (`keep`/`drop`/`escalate`) are advisory:
    ///    every finding is kept with its recorded severity. Rejected
    ///    drops (drops aimed at `Severity::Issue` findings) are still
    ///    counted, computed by simulating the severity floor without
    ///    mutating anything.
    /// 2. A routed `risk_area` with a finding at/above its
    ///    `min_severity` yields that rule's verdict (`request_changes`
    ///    or `needs_human`). Deterministic `[risk]` rules keep gating:
    ///    they never read the model's answers.
    /// 3. Otherwise APPROVE. The model's `needs_human` answer is
    ///    advisory and never moves the verdict or the exit code.
    ///
    /// When `answers` is `None` (decision layer skipped or failed) the
    /// verdict comes from the deterministic `[risk]` rules alone.
    pub fn apply_gate(
        &self,
        findings: &[Finding],
        risk_area: RiskArea,
        answers: Option<&DecisionAnswers>,
    ) -> (Verdict, usize) {
        let mut rejected_drops = 0usize;
        if let Some(a) = answers
            && a.finding_decisions.len() == findings.len()
        {
            // Severity floor, simulated: a drop aimed at a finding at
            // `Severity::Issue` would be rejected, so count it. The
            // findings themselves are never mutated (advisory model).
            for (f, d) in findings.iter().zip(&a.finding_decisions) {
                if matches!(d.choice, crate::decision::Choice::Drop)
                    && f.severity >= Severity::Issue
                {
                    rejected_drops += 1;
                }
            }
        }
        let verdict = self.gate_verdict(findings, risk_area);
        (verdict, rejected_drops)
    }

    /// Deterministic gate verdict for the (unchanged) findings. Reads
    /// only the `[risk]` rules and the findings — never the model's
    /// answers, which are advisory (issue #266).
    fn gate_verdict(&self, findings: &[Finding], risk_area: RiskArea) -> Verdict {
        if let Some(rule) = self.risk.get(risk_area.as_str())
            && matches!(rule.verdict, Verdict::RequestChanges | Verdict::NeedsHuman)
            && findings.iter().any(|f| f.severity >= rule.min_severity)
        {
            return rule.verdict;
        }
        Verdict::Approve
    }
}

/// The `Decision:` summary line for the report (SPEC §9 report format).
pub fn decision_line(risk_area: RiskArea, answers: &DecisionAnswers, verdict: Verdict) -> String {
    format!(
        "Decision: risk_area={} · needs_human={:.2} → verdict: {}",
        risk_area.as_str(),
        answers.needs_human,
        verdict,
    )
}
