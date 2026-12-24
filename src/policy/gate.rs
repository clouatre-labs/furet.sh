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
        finding_decisions: Vec::new(),
    }
}

#[test]
fn needs_human_above_threshold_is_needs_human_verdict() {
    let mut findings = vec![finding(Severity::Suggestion)];
    let policy = Policy::default();
    let a = answers(0.80);
    assert_eq!(
        policy.apply_gate(&mut findings, RiskArea::None, Some(&a)).0,
        Verdict::NeedsHuman
    );
}

#[test]
fn needs_human_below_threshold_approves() {
    let mut findings = vec![finding(Severity::Suggestion)];
    let policy = Policy::default();
    let a = answers(0.50);
    assert_eq!(
        policy.apply_gate(&mut findings, RiskArea::None, Some(&a)).0,
        Verdict::Approve
    );
}

#[test]
fn money_risk_with_warning_finding_requests_changes() {
    let mut findings = vec![finding(Severity::Warning)];
    let policy = Policy::default();
    let a = answers(0.10);
    assert_eq!(
        policy
            .apply_gate(&mut findings, RiskArea::Money, Some(&a))
            .0,
        Verdict::RequestChanges
    );
}

#[test]
fn money_risk_without_matching_finding_approves() {
    let mut findings = vec![finding(Severity::Info)];
    let policy = Policy::default();
    let a = answers(0.10);
    assert_eq!(
        policy
            .apply_gate(&mut findings, RiskArea::Money, Some(&a))
            .0,
        Verdict::Approve
    );
}

#[test]
fn layer_zero_routes_risk_area_deterministically() {
    let policy = Policy::default();
    let mut warning = vec![finding(Severity::Warning)];
    assert_eq!(
        policy.apply_gate(&mut warning, RiskArea::Money, None).0,
        Verdict::RequestChanges
    );
    let mut safe = vec![finding(Severity::Warning)];
    assert_eq!(
        policy.apply_gate(&mut safe, RiskArea::None, None).0,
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
        policy.apply_gate(&mut findings, RiskArea::None, Some(&a)).0,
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
    let (verdict, rejected) = policy.apply_gate(&mut findings, RiskArea::None, Some(&a));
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
        policy
            .apply_gate(&mut findings, RiskArea::Money, Some(&a))
            .0,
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
        policy
            .apply_gate(&mut ci_findings, RiskArea::Ci, Some(&ci_answers))
            .0,
        Verdict::NeedsHuman
    );

    // Act & Assert: ci with Info (below Warning) falls through to Approve.
    let mut ci_info = vec![finding(Severity::Info)];
    assert_eq!(
        policy
            .apply_gate(&mut ci_info, RiskArea::Ci, Some(&ci_answers))
            .0,
        Verdict::Approve
    );

    // Act & Assert: data with Suggestion triggers RequestChanges.
    let mut data_findings = vec![finding(Severity::Suggestion)];
    let data_answers = answers(0.0);
    assert_eq!(
        policy
            .apply_gate(&mut data_findings, RiskArea::Data, Some(&data_answers))
            .0,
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
