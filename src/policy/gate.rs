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

/// Layer 1 is advisory (issue #266): a needs_human answer of 1.0 with no
/// matching [risk] rule approves; a deterministic [risk] needs_human rule
/// with a breaching finding still gates to NeedsHuman.
#[test]
fn needs_human_answer_is_advisory_but_risk_rule_still_gates() {
    let policy = Policy::default();
    // Act & Assert: needs_human 1.0 with no [risk] rule match yields Approve.
    let findings = vec![finding(Severity::Suggestion)];
    let a = answers(1.0);
    assert_eq!(
        policy.apply_gate(&findings, RiskArea::None, Some(&a)).0,
        Verdict::Approve
    );
    // Act & Assert: a [risk] needs_human rule with a breaching finding
    // still yields NeedsHuman (deterministic rules keep gating).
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
        risk_policy
            .apply_gate(&ci_findings, RiskArea::Ci, Some(&a))
            .0,
        Verdict::NeedsHuman
    );
}

#[test]
fn money_risk_with_warning_finding_requests_changes() {
    let findings = vec![finding(Severity::Warning)];
    let policy = Policy::default();
    let a = answers(0.10);
    assert_eq!(
        policy.apply_gate(&findings, RiskArea::Money, Some(&a)).0,
        Verdict::RequestChanges
    );
}

#[test]
fn money_risk_without_matching_finding_approves() {
    let findings = vec![finding(Severity::Info)];
    let policy = Policy::default();
    let a = answers(0.10);
    assert_eq!(
        policy.apply_gate(&findings, RiskArea::Money, Some(&a)).0,
        Verdict::Approve
    );
}

#[test]
fn layer_zero_routes_risk_area_deterministically() {
    let policy = Policy::default();
    let warning = vec![finding(Severity::Warning)];
    assert_eq!(
        policy.apply_gate(&warning, RiskArea::Money, None).0,
        Verdict::RequestChanges
    );
    let safe = vec![finding(Severity::Warning)];
    assert_eq!(
        policy.apply_gate(&safe, RiskArea::None, None).0,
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
        .map(|&choice| crate::decision::FindingDecision {
            choice,
            margin: None,
        })
        .collect();
    base
}

/// Advisory model (issue #266): Drop answers keep every finding with its
/// recorded severity; the verdict comes only from the deterministic rules.
#[test]
fn drop_answers_keep_every_finding_with_rejected_drops_counted() {
    // Arrange: Drop answers on an Issue-severity finding and on an Info
    // finding (#101 floor still counts the rejected override).
    let policy = Policy::default();
    let findings = vec![finding(Severity::Issue), finding(Severity::Info)];
    let a = with_decisions(
        answers(0.0),
        &[crate::decision::Choice::Drop, crate::decision::Choice::Drop],
    );
    // Act
    let (verdict, rejected) = policy.apply_gate(&findings, RiskArea::None, Some(&a));
    // Assert: every finding is kept unchanged; the floor-rejected drop on
    // the Issue finding is still counted; the verdict is Approve (no [risk]
    // rule matched and the model's answers are advisory).
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0].severity, Severity::Issue);
    assert_eq!(findings[1].severity, Severity::Info);
    assert_eq!(rejected, 1);
    assert_eq!(verdict, Verdict::Approve);
}

/// Advisory model (issue #266): Escalate answers leave severities
/// unchanged; no synthetic severity breach can be manufactured by the
/// model.
#[test]
fn escalate_answers_leave_severities_unchanged() {
    let policy = Policy::default();
    // A Warning would escalate to Issue under the old model; now it stays.
    let findings = vec![finding(Severity::Warning), finding(Severity::Issue)];
    let a = with_decisions(
        answers(0.0),
        &[
            crate::decision::Choice::Escalate,
            crate::decision::Choice::Escalate,
        ],
    );
    policy.apply_gate(&findings, RiskArea::None, Some(&a));
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0].severity, Severity::Warning);
    assert_eq!(findings[1].severity, Severity::Issue);
}

#[test]
fn keep_choice_keeps_finding_unchanged() {
    let policy = Policy::default();
    let findings = vec![finding(Severity::Warning)];
    let a = with_decisions(answers(0.0), &[crate::decision::Choice::Keep]);
    policy.apply_gate(&findings, RiskArea::None, Some(&a));
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, Severity::Warning);
}

/// Advisory model (issue #266): a Drop answer cannot mask a finding, so
/// the deterministic [risk] rule still routes the verdict.
#[test]
fn kept_findings_still_route_risk_verdict() {
    let policy = Policy::default();
    let findings = vec![finding(Severity::Warning)];
    let a = with_decisions(answers(0.0), &[crate::decision::Choice::Drop]);
    assert_eq!(
        policy.apply_gate(&findings, RiskArea::Money, Some(&a)).0,
        Verdict::RequestChanges
    );
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, Severity::Warning);
}

#[test]
fn skipped_or_mismatched_decisions_keep_all_findings() {
    let policy = Policy::default();
    // No decision layer at all.
    let findings = vec![finding(Severity::Warning)];
    policy.apply_gate(&findings, RiskArea::None, None);
    assert_eq!(findings.len(), 1);
    // Decision present but per-finding answers missing/mismatched.
    let findings = vec![finding(Severity::Warning), finding(Severity::Info)];
    let a = with_decisions(answers(0.0), &[crate::decision::Choice::Drop]);
    policy.apply_gate(&findings, RiskArea::None, Some(&a));
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0].severity, Severity::Warning);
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

/// Advisory contract (SPEC §8.2): margins are display-only. The same
/// answers with and without margins yield identical findings, verdict, and
/// SARIF output.
#[test]
fn margins_never_alter_findings_verdict_or_sarif() {
    let policy = Policy::default();
    let findings = vec![finding(Severity::Warning)];
    let without = with_decisions(answers(0.10), &[crate::decision::Choice::Drop]);
    let mut with = without.clone();
    with.finding_decisions[0].margin = Some(0.05);
    let (v_plain, rejected_plain) = policy.apply_gate(&findings, RiskArea::Money, Some(&without));
    let plain_findings: Vec<_> = findings
        .iter()
        .map(|f| (f.rule_id.clone(), f.severity))
        .collect();
    let (v_margin, rejected_margin) = policy.apply_gate(&findings, RiskArea::Money, Some(&with));
    // Assert: findings, verdict, and rejected-drop count are identical.
    assert_eq!(v_plain, v_margin);
    assert_eq!(rejected_plain, rejected_margin);
    let margin_findings: Vec<_> = findings
        .iter()
        .map(|f| (f.rule_id.clone(), f.severity))
        .collect();
    assert_eq!(plain_findings, margin_findings);
    // SARIF bytes are unchanged by margins.
    let sarif_plain = crate::report::Report {
        layer: Some("decision"),
        verdict: Some(v_plain),
        risk_area: Some(RiskArea::Money),
        needs_human: Some(0.10),
        ..crate::report::Report::new(findings.clone())
    }
    .render_sarif()
    .unwrap();
    let sarif_margin = crate::report::Report {
        layer: Some("decision"),
        verdict: Some(v_margin),
        risk_area: Some(RiskArea::Money),
        needs_human: Some(0.10),
        min_margin: Some(0.05),
        ..crate::report::Report::new(findings.clone())
    }
    .render_sarif()
    .unwrap();
    assert_eq!(sarif_plain, sarif_margin);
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
    let ci_findings = vec![finding(Severity::Warning)];
    let ci_answers = answers(0.0);
    assert_eq!(
        policy
            .apply_gate(&ci_findings, RiskArea::Ci, Some(&ci_answers))
            .0,
        Verdict::NeedsHuman
    );

    // Act & Assert: ci with Info (below Warning) falls through to Approve.
    let ci_info = vec![finding(Severity::Info)];
    assert_eq!(
        policy
            .apply_gate(&ci_info, RiskArea::Ci, Some(&ci_answers))
            .0,
        Verdict::Approve
    );

    // Act & Assert: data with Suggestion triggers RequestChanges.
    let data_findings = vec![finding(Severity::Suggestion)];
    let data_answers = answers(0.0);
    assert_eq!(
        policy
            .apply_gate(&data_findings, RiskArea::Data, Some(&data_answers))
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
