// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Policy table: built-in defaults or a versioned `furet.toml`
//! (SPEC §8.3, §10, §16.4), plus the verdict gate (SPEC §8).

use crate::decision::{DecisionAnswers, RiskArea};
use crate::findings::{Finding, Severity};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt;

/// Review verdict after merging Layer 0 findings with Layer 1 answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Approve,
    RequestChanges,
    NeedsHuman,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Approve => "approve",
            Verdict::RequestChanges => "request_changes",
            Verdict::NeedsHuman => "needs_human",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "approve" => Some(Verdict::Approve),
            "request_changes" => Some(Verdict::RequestChanges),
            "needs_human" => Some(Verdict::NeedsHuman),
            _ => None,
        }
    }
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

/// Risk-area routing rule (SPEC §8.3 `[risk]`).
#[derive(Debug, Clone, Serialize)]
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
    /// Where this policy was loaded from.
    pub source: String,
}

impl Default for Policy {
    fn default() -> Self {
        let mut risk = BTreeMap::new();
        risk.insert(
            "money".to_string(),
            RiskRule {
                verdict: Verdict::RequestChanges,
                min_severity: Severity::Warning,
            },
        );
        risk.insert(
            "auth".to_string(),
            RiskRule {
                verdict: Verdict::RequestChanges,
                min_severity: Severity::Warning,
            },
        );
        Self {
            version: 1,
            fail_on: Severity::Issue,
            needs_human_threshold: 0.65,
            risk,
            source: "built-in defaults".to_string(),
        }
    }
}

fn severity_from_str(s: &str) -> Option<Severity> {
    match s {
        "info" => Some(Severity::Info),
        "suggestion" => Some(Severity::Suggestion),
        "warning" => Some(Severity::Warning),
        "issue" => Some(Severity::Issue),
        _ => None,
    }
}

/// Load the effective policy with precedence (SPEC §16.4): explicit
/// `--policy` path, then repo-root `furet.toml`, then built-in defaults.
/// First found wins; no merge semantics. Unknown keys produce warnings;
/// an unsupported version is an environment error (exit 2).
/// `repo_root` is the resolved `git rev-parse --show-toplevel` (issue #99)
/// so a subdirectory invocation still finds the repo-root config.
pub fn load(
    explicit: Option<&std::path::Path>,
    repo_root: &std::path::Path,
) -> anyhow::Result<(Policy, Vec<String>)> {
    match explicit {
        Some(p) => {
            let text = std::fs::read_to_string(p)
                .map_err(|e| anyhow::anyhow!("policy file not readable: {}: {e}", p.display()))?;
            parse_toml(&text, format!("{}", p.display()))
        }
        None => {
            let repo = repo_root.join("furet.toml");
            if repo.is_file() {
                let text = std::fs::read_to_string(&repo)?;
                return parse_toml(&text, "repo furet.toml".to_string());
            }
            Ok((Policy::default(), Vec::new()))
        }
    }
}

/// Parse `furet.toml` text into a policy. Unknown keys warn; a version
/// other than 1 fails hard.
pub fn parse_toml(text: &str, source: String) -> anyhow::Result<(Policy, Vec<String>)> {
    let mut policy = Policy {
        source,
        ..Policy::default()
    };
    let mut warnings = Vec::new();

    let raw: toml::Value = toml::from_str(text)?;
    let root = raw
        .as_table()
        .ok_or_else(|| anyhow::anyhow!("policy file must be a TOML table"))?;

    for key in root.keys() {
        if !matches!(key.as_str(), "policy" | "gate" | "risk" | "environments") {
            warnings.push(format!(
                "unknown top-level key {key:?} in policy file; ignored"
            ));
        }
    }

    if let Some(meta) = root.get("policy").and_then(toml::Value::as_table) {
        for key in meta.keys() {
            if key != "version" {
                warnings.push(format!("unknown key {key:?} in [policy]; ignored"));
            }
        }
        let version = meta.get("version").and_then(toml::Value::as_integer);
        match version {
            Some(1) => {}
            Some(other) => {
                anyhow::bail!("unsupported policy version {other}; expected 1");
            }
            None => {
                anyhow::bail!("[policy] version must be an integer; expected 1");
            }
        }
    }

    if let Some(gate) = root.get("gate").and_then(toml::Value::as_table) {
        for key in gate.keys() {
            if !matches!(key.as_str(), "fail_on" | "needs_human_threshold") {
                warnings.push(format!("unknown key {key:?} in [gate]; ignored"));
            }
        }
        if let Some(severities) = gate.get("fail_on").and_then(toml::Value::as_array) {
            let mut parsed = Vec::new();
            for v in severities {
                match v.as_str().and_then(severity_from_str) {
                    Some(s) => parsed.push(s),
                    None => warnings.push(format!(
                        "unknown severity {} in [gate] fail_on; ignored",
                        v.as_str().unwrap_or("<non-string>")
                    )),
                }
            }
            if parsed.is_empty() {
                warnings.push("[gate] fail_on is empty; using default issue".to_string());
            } else {
                parsed.sort();
                policy.fail_on = parsed[0];
            }
        } else if gate.get("fail_on").and_then(toml::Value::as_str).is_some() {
            // Issue #105: a bare string must not silently fall back to the
            // default — warn that the key is named so the author fixes it.
            warnings.push(
                "[gate] fail_on must be an array of severities, e.g. [\"issue\"]; the bare string was ignored and the default issue applies"
                    .to_string(),
            );
        }
        if let Some(v) = gate.get("needs_human_threshold") {
            match v.as_float().or_else(|| v.as_integer().map(|i| i as f64)) {
                Some(f) if (0.0..=1.0).contains(&f) => policy.needs_human_threshold = f,
                _ => warnings.push(
                    "[gate] needs_human_threshold must be a number in [0.0, 1.0]; ignored"
                        .to_string(),
                ),
            }
        }
    }

    if let Some(risk) = root.get("risk").and_then(toml::Value::as_table) {
        for (area, rule) in risk {
            let Some(rule_table) = rule.as_table() else {
                warnings.push(format!("[risk.{area}] must be a table; ignored"));
                continue;
            };
            for key in rule_table.keys() {
                if !matches!(key.as_str(), "verdict" | "min_severity") {
                    warnings.push(format!("unknown key {key:?} in [risk.{area}]; ignored"));
                }
            }
            let verdict = rule_table
                .get("verdict")
                .and_then(toml::Value::as_str)
                .and_then(Verdict::parse);
            let min_severity = rule_table
                .get("min_severity")
                .and_then(toml::Value::as_str)
                .and_then(severity_from_str);
            match (verdict, min_severity) {
                (Some(v), Some(s)) => {
                    policy.risk.insert(
                        area.trim().to_lowercase(),
                        RiskRule {
                            verdict: v,
                            min_severity: s,
                        },
                    );
                }
                _ => warnings.push(format!(
                    "[risk.{area}] needs known verdict and min_severity strings; ignored"
                )),
            }
        }
    }

    Ok((policy, warnings))
}

impl Policy {
    /// Merge Layer 0 findings with deterministic `risk_area` and optional Layer 1 answers.
    /// See [`Policy::apply_gate_with_outcome`] for the merge rules.
    pub fn apply_gate(
        &self,
        findings: &mut Vec<Finding>,
        risk_area: RiskArea,
        answers: Option<&DecisionAnswers>,
    ) -> Verdict {
        self.apply_gate_with_outcome(findings, risk_area, answers).0
    }

    /// Same merge as [`Policy::apply_gate`], plus the number of rejected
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
    pub fn apply_gate_with_outcome(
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

    /// The `Decision:` summary line for the report (SPEC §9 report format).
    pub fn decision_line(
        &self,
        risk_area: RiskArea,
        answers: &DecisionAnswers,
        verdict: Verdict,
    ) -> String {
        format!(
            "Decision: risk_area={} · needs_human={:.2} → verdict: {}",
            risk_area.as_str(),
            answers.needs_human,
            verdict,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(severity: Severity) -> Finding {
        Finding {
            rule_id: "test/rule".into(),
            severity,
            confidence: crate::findings::Confidence::High,
            file: "a.yml".into(),
            line: 1,
            message: "m".into(),
            remediation: "r".into(),
            authority: "https://example.test".into(),
            origin: crate::findings::Origin::Rule,
        }
    }

    fn answers(needs_human: f64) -> DecisionAnswers {
        DecisionAnswers {
            needs_human,
            finding_decisions: Vec::new(),
        }
    }

    #[test]
    fn parses_valid_table() {
        let text = r#"
[policy]
version = 1

[gate]
fail_on = ["issue"]
needs_human_threshold = 0.70

[risk]
money = { verdict = "request_changes", min_severity = "suggestion" }
"#;
        let (policy, warnings) = parse_toml(text, "test".to_string()).unwrap();
        assert!(warnings.is_empty());
        assert_eq!(policy.version, 1);
        assert_eq!(policy.fail_on, Severity::Issue);
        assert!((policy.needs_human_threshold - 0.70).abs() < f64::EPSILON);
        assert_eq!(policy.source, "test");
        let money = policy.risk.get("money").unwrap();
        assert_eq!(money.verdict, Verdict::RequestChanges);
        assert_eq!(money.min_severity, Severity::Suggestion);
    }

    #[test]
    fn missing_explicit_file_is_an_error_but_defaults_load_cleanly() {
        // An explicitly requested missing policy file is a usage error.
        assert!(
            load(
                Some(std::path::Path::new("/nonexistent/furet.toml")),
                std::path::Path::new(".")
            )
            .is_err()
        );
        // No explicit path (and no config files present) -> built-in defaults.
        let (policy, warnings) = load(None, std::path::Path::new(".")).unwrap();
        assert!(warnings.is_empty());
        assert_eq!(policy.version, 1);
        assert_eq!(policy.fail_on, Severity::Issue);
        assert!(policy.risk.contains_key("money"));
    }

    #[test]
    fn bad_version_is_a_hard_error() {
        let text = "[policy]\nversion = 99\n";
        let err = parse_toml(text, "test".to_string()).unwrap_err();
        assert!(err.to_string().contains("unsupported policy version 99"));
    }

    #[test]
    fn unknown_keys_warn_but_do_not_error() {
        let text = r#"
[policy]
version = 1
mystery = true

[gate]
fail_on = ["issue", "banana"]
nope = 1

[risk]
ci = { verdict = "needs_human", min_severity = "warning", extra = 1 }
"#;
        let (policy, warnings) = parse_toml(text, "test".to_string()).unwrap();
        assert_eq!(warnings.len(), 4, "warnings: {warnings:?}");
        assert!(warnings.iter().any(|w| w.contains("mystery")));
        assert!(warnings.iter().any(|w| w.contains("banana")));
        assert_eq!(policy.risk.get("ci").unwrap().verdict, Verdict::NeedsHuman);
    }

    #[test]
    fn drop_and_escalate_threshold_are_unknown_keys_and_warn() {
        let text =
            "[policy]\nversion = 1\n\n[gate]\ndrop_threshold = 0.25\nescalate_threshold = 0.80\n";
        let (policy, warnings) = parse_toml(text, "test".to_string()).unwrap();
        assert_eq!(warnings.len(), 2, "warnings: {warnings:?}");
        assert!(warnings[0].contains("drop_threshold"));
        assert!(warnings[1].contains("escalate_threshold"));
        assert_eq!(policy.version, 1);
    }

    #[test]
    fn needs_human_above_threshold_is_needs_human_verdict() {
        let mut findings = vec![finding(Severity::Suggestion)];
        let policy = Policy::default();
        let a = answers(0.80);
        assert_eq!(
            policy.apply_gate(&mut findings, RiskArea::None, Some(&a)),
            Verdict::NeedsHuman
        );
    }

    #[test]
    fn needs_human_below_threshold_approves() {
        let mut findings = vec![finding(Severity::Suggestion)];
        let policy = Policy::default();
        let a = answers(0.50);
        assert_eq!(
            policy.apply_gate(&mut findings, RiskArea::None, Some(&a)),
            Verdict::Approve
        );
    }

    #[test]
    fn money_risk_with_warning_finding_requests_changes() {
        let mut findings = vec![finding(Severity::Warning)];
        let policy = Policy::default();
        let a = answers(0.10);
        assert_eq!(
            policy.apply_gate(&mut findings, RiskArea::Money, Some(&a)),
            Verdict::RequestChanges
        );
    }

    #[test]
    fn money_risk_without_matching_finding_approves() {
        let mut findings = vec![finding(Severity::Info)];
        let policy = Policy::default();
        let a = answers(0.10);
        assert_eq!(
            policy.apply_gate(&mut findings, RiskArea::Money, Some(&a)),
            Verdict::Approve
        );
    }

    #[test]
    fn layer_zero_routes_risk_area_deterministically() {
        let policy = Policy::default();
        let mut warning = vec![finding(Severity::Warning)];
        assert_eq!(
            policy.apply_gate(&mut warning, RiskArea::Money, None),
            Verdict::RequestChanges
        );
        let mut safe = vec![finding(Severity::Warning)];
        assert_eq!(
            policy.apply_gate(&mut safe, RiskArea::None, None),
            Verdict::Approve
        );
        assert_eq!(safe[0].severity, Severity::Warning);
    }

    fn with_decisions(
        mut base: DecisionAnswers,
        decisions: &[crate::decision::Choice],
    ) -> DecisionAnswers {
        base.finding_decisions = decisions
            .iter()
            .map(|&choice| crate::decision::FindingDecision { choice })
            .collect();
        base
    }

    #[test]
    fn drop_choice_drops_the_finding() {
        let policy = Policy::default();
        let mut findings = vec![finding(Severity::Warning), finding(Severity::Info)];
        let a = with_decisions(
            answers(0.0),
            &[crate::decision::Choice::Drop, crate::decision::Choice::Drop],
        );
        assert_eq!(
            policy.apply_gate(&mut findings, RiskArea::None, Some(&a)),
            Verdict::Approve
        );
        assert!(findings.is_empty());
    }

    #[test]
    fn drop_choice_on_issue_finding_is_kept_and_recorded_as_rejected_override() {
        // Arrange: the decision layer tries to drop an Issue finding (#101).
        let policy = Policy::default();
        let mut findings = vec![finding(Severity::Issue), finding(Severity::Info)];
        let a = with_decisions(
            answers(0.0),
            &[crate::decision::Choice::Drop, crate::decision::Choice::Drop],
        );
        // Act
        let (verdict, rejected) =
            policy.apply_gate_with_outcome(&mut findings, RiskArea::None, Some(&a));
        // Assert: the Issue finding survives the drop (severity floor); the
        // info finding is still dropped and the override is recorded.
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Issue);
        assert_eq!(rejected, 1);
        // The surviving Issue finding fails the gate.
        assert_eq!(verdict, Verdict::Approve);
        assert!(findings.iter().any(|f| f.severity >= Severity::Issue));
    }

    #[test]
    fn keep_choice_keeps_finding_unchanged() {
        let policy = Policy::default();
        let mut findings = vec![finding(Severity::Warning)];
        let a = with_decisions(answers(0.0), &[crate::decision::Choice::Keep]);
        policy.apply_gate(&mut findings, RiskArea::None, Some(&a));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Warning);
    }

    #[test]
    fn escalate_choice_survives_and_escalates_one_step_capped() {
        let policy = Policy::default();
        // warning -> issue.
        let mut findings = vec![finding(Severity::Warning)];
        let a = with_decisions(answers(0.0), &[crate::decision::Choice::Escalate]);
        policy.apply_gate(&mut findings, RiskArea::None, Some(&a));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Issue);
        // capped at issue
        let mut findings = vec![finding(Severity::Issue)];
        policy.apply_gate(&mut findings, RiskArea::None, Some(&a));
        assert_eq!(findings[0].severity, Severity::Issue);
    }

    #[test]
    fn skipped_or_mismatched_decisions_keep_all_findings() {
        let policy = Policy::default();
        // No decision layer at all.
        let mut findings = vec![finding(Severity::Warning)];
        policy.apply_gate(&mut findings, RiskArea::None, None);
        assert_eq!(findings.len(), 1);
        // Decision present but per-finding answers missing/mismatched.
        let mut findings = vec![finding(Severity::Warning), finding(Severity::Info)];
        let a = with_decisions(answers(0.0), &[crate::decision::Choice::Drop]);
        policy.apply_gate(&mut findings, RiskArea::None, Some(&a));
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].severity, Severity::Warning);
    }

    #[test]
    fn dropped_findings_do_not_route_risk_verdict_or_fail_gate() {
        let policy = Policy::default();
        let mut findings = vec![finding(Severity::Warning)];
        let a = with_decisions(answers(0.0), &[crate::decision::Choice::Drop]);
        assert_eq!(
            policy.apply_gate(&mut findings, RiskArea::Money, Some(&a)),
            Verdict::Approve
        );
        assert!(findings.is_empty());
    }

    #[test]
    fn risk_rule_honors_needs_human_and_request_changes() {
        // Arrange: custom [risk] rules for ci (needs_human) and data (request_changes).
        let text = r#"
[policy]
version = 1

[risk]
ci = { verdict = "needs_human", min_severity = "warning" }
data = { verdict = "request_changes", min_severity = "suggestion" }
"#;
        let (policy, warnings) = parse_toml(text, "test".to_string()).unwrap();
        assert!(warnings.is_empty());

        // Act & Assert: ci with Warning triggers NeedsHuman even with low needs_human score.
        let mut ci_findings = vec![finding(Severity::Warning)];
        let ci_answers = answers(0.0);
        assert_eq!(
            policy.apply_gate(&mut ci_findings, RiskArea::Ci, Some(&ci_answers)),
            Verdict::NeedsHuman
        );

        // Act & Assert: ci with Info (below Warning) falls through to Approve.
        let mut ci_info = vec![finding(Severity::Info)];
        assert_eq!(
            policy.apply_gate(&mut ci_info, RiskArea::Ci, Some(&ci_answers)),
            Verdict::Approve
        );

        // Act & Assert: data with Suggestion triggers RequestChanges.
        let mut data_findings = vec![finding(Severity::Suggestion)];
        let data_answers = answers(0.0);
        assert_eq!(
            policy.apply_gate(&mut data_findings, RiskArea::Data, Some(&data_answers)),
            Verdict::RequestChanges
        );
    }

    #[test]
    fn decision_line_formats_risk_area_needs_human_and_verdict() {
        let policy = Policy::default();
        let a = answers(0.42);
        assert_eq!(
            policy.decision_line(RiskArea::Auth, &a, Verdict::RequestChanges),
            "Decision: risk_area=auth · needs_human=0.42 → verdict: REQUEST_CHANGES"
        );
    }

    #[test]
    fn verdict_as_str_matches_snake_case_serialization() {
        assert_eq!(Verdict::Approve.as_str(), "approve");
        assert_eq!(Verdict::RequestChanges.as_str(), "request_changes");
        assert_eq!(Verdict::NeedsHuman.as_str(), "needs_human");
    }
}
