// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Gate and report-line tests over the public policy API.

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
        input_tokens: None,
        finding_decisions: Vec::new(),
    }
}

/// Layer 1 is advisory (issue #266): with no matching [risk] rule the gate
/// approves; a deterministic [risk] needs_human rule with a breaching
/// finding gates to NeedsHuman.
#[test]
fn unmatched_risk_approves_and_needs_human_rule_gates() {
    let policy = Policy::default();
    // Act & Assert: no [risk] rule match yields Approve.
    let findings = vec![finding(Severity::Suggestion)];
    assert_eq!(
        policy.apply_gate(&findings, RiskArea::None),
        Verdict::Approve
    );
    // Act & Assert: a [risk] needs_human rule with a breaching finding
    // yields NeedsHuman (deterministic rules keep gating).
    let text = r#"
[policy]
version = 1

[risk]
ci = { verdict = "needs_human", min_severity = "warning" }
"#;
    let (risk_policy, warnings) = parse_toml(text, "test".to_string()).unwrap();
    assert!(warnings.is_empty());
    let ci_findings = vec![finding(Severity::Warning)];
    assert_eq!(
        risk_policy.apply_gate(&ci_findings, RiskArea::Ci),
        Verdict::NeedsHuman
    );
}

#[test]
fn money_risk_with_warning_finding_requests_changes() {
    let findings = vec![finding(Severity::Warning)];
    let policy = Policy::default();
    assert_eq!(
        policy.apply_gate(&findings, RiskArea::Money),
        Verdict::RequestChanges
    );
}

#[test]
fn money_risk_without_matching_finding_approves() {
    let findings = vec![finding(Severity::Info)];
    let policy = Policy::default();
    assert_eq!(
        policy.apply_gate(&findings, RiskArea::Money),
        Verdict::Approve
    );
}

#[test]
fn layer_zero_routes_risk_area_deterministically() {
    let policy = Policy::default();
    let warning = vec![finding(Severity::Warning)];
    assert_eq!(
        policy.apply_gate(&warning, RiskArea::Money),
        Verdict::RequestChanges
    );
    let safe = vec![finding(Severity::Warning)];
    assert_eq!(policy.apply_gate(&safe, RiskArea::None), Verdict::Approve);
    assert_eq!(safe[0].severity, Severity::Warning);
}

#[test]
fn decision_line_appends_min_margin_between_needs_human_and_arrow() {
    // Arrange: two finding decisions with margins 0.90 and 0.05.
    let mut a = answers(0.42);
    a.finding_decisions = vec![
        crate::decision::FindingDecision {
            choice: crate::decision::Choice::Drop,
            margin: Some(0.90),
        },
        crate::decision::FindingDecision {
            choice: crate::decision::Choice::Keep,
            margin: Some(0.05),
        },
    ];
    // Act & Assert: the minimum margin is carried at 3-decimal precision.
    assert_eq!(
        decision_line(RiskArea::Auth, &a, Verdict::RequestChanges),
        "Decision: risk_area=auth · needs_human=0.42 · min_margin=0.050 → verdict: REQUEST_CHANGES"
    );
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

    // Act & Assert: ci with Warning triggers NeedsHuman.
    let ci_findings = vec![finding(Severity::Warning)];
    assert_eq!(
        policy.apply_gate(&ci_findings, RiskArea::Ci),
        Verdict::NeedsHuman
    );

    // Act & Assert: ci with Info (below Warning) falls through to Approve.
    let ci_info = vec![finding(Severity::Info)];
    assert_eq!(policy.apply_gate(&ci_info, RiskArea::Ci), Verdict::Approve);

    // Act & Assert: data with Suggestion triggers RequestChanges.
    let data_findings = vec![finding(Severity::Suggestion)];
    assert_eq!(
        policy.apply_gate(&data_findings, RiskArea::Data),
        Verdict::RequestChanges
    );
}

#[test]
fn decision_line_formats_risk_area_needs_human_and_verdict() {
    let a = answers(0.42);
    assert_eq!(
        decision_line(RiskArea::Auth, &a, Verdict::RequestChanges),
        "Decision: risk_area=auth · needs_human=0.42 → verdict: REQUEST_CHANGES"
    );
}
