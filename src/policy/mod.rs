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
    /// Layer 1 answers. Returns the verdict and the number of rejected
    /// `drop` decisions (drops aimed at `Severity::Issue` findings, which
    /// the severity floor keeps — issue #101). The caller surfaces the
    /// count in the report so a rejected drop is never invisible.
    ///
    /// Merge rules:
    /// 1. Per-finding decisions: `drop` drops the finding (never one at
    ///    `Severity::Issue` — the severity floor keeps it), `escalate`
    ///    raises it one step (capped at `issue`), `keep` keeps it.
    /// 2. A routed `risk_area` with a surviving finding at/above its
    ///    `min_severity` yields that rule's verdict (`request_changes` or
    ///    `needs_human`) in both Layer 0 and Layer 1.
    /// 3. `needs_human` at/above `needs_human_threshold` yields NEEDS_HUMAN.
    /// 4. Otherwise APPROVE.
    ///
    /// When `answers` is `None` (decision layer skipped or failed) every
    /// finding is kept; drops never happen without a decision layer.
    pub fn apply_gate(
        &self,
        findings: &mut Vec<Finding>,
        risk_area: RiskArea,
        answers: Option<&DecisionAnswers>,
    ) -> (Verdict, usize) {
        let mut rejected_drops = 0usize;
        if let Some(a) = answers
            && a.finding_decisions.len() == findings.len()
        {
            let mut kept = Vec::with_capacity(findings.len());
            for (f, d) in findings.drain(..).zip(&a.finding_decisions) {
                let mut f = f;
                match d.choice {
                    // Severity floor: the decision layer may never remove
                    // a finding at Severity::Issue; a `drop` aimed at one
                    // is kept and counted as a rejected override.
                    crate::decision::Choice::Drop if f.severity < Severity::Issue => continue,
                    crate::decision::Choice::Drop => rejected_drops += 1,
                    crate::decision::Choice::Escalate => {
                        f.severity = f.severity.next_up();
                    }
                    crate::decision::Choice::Keep => {}
                }
                kept.push(f);
            }
            *findings = kept;
        }
        let verdict = self.gate_verdict(findings, risk_area, answers);
        (verdict, rejected_drops)
    }

    /// Deterministic gate verdict for the (post-drop) findings.
    fn gate_verdict(
        &self,
        findings: &[Finding],
        risk_area: RiskArea,
        answers: Option<&DecisionAnswers>,
    ) -> Verdict {
        if let Some(rule) = self.risk.get(risk_area.as_str())
            && matches!(rule.verdict, Verdict::RequestChanges | Verdict::NeedsHuman)
            && findings.iter().any(|f| f.severity >= rule.min_severity)
        {
            return rule.verdict;
        }
        if let Some(a) = answers
            && a.needs_human >= self.needs_human_threshold
        {
            return Verdict::NeedsHuman;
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
