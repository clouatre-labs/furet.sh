// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Decision-layer calibration replay (SPEC §8.3): walks `fixtures/eval/`
//! and replays each recorded answer envelope through `parse_answers` and
//! the verdict gate, asserting the expected verdict and post-gate findings.
//!
//! Envelopes are pinned to a wording version (`decision::WORDING_VERSION`);
//! a mismatch fails with a message instructing re-recording, so threshold
//! tuning never replays answers to a different question wording.
//!
//! The policy is constructed explicitly (`Policy::default()`), never via
//! `policy::load`, so a local `furet.toml` cannot skew replay outcomes.

use std::fs;
use std::path::{Path, PathBuf};

use furet_cli::decision;
use furet_cli::findings::{Confidence, Finding, Origin, Severity};
use furet_cli::policy::{Policy, Verdict};

/// Test-private envelope DTO: mirrors `fixtures/eval/*.json` only. The
/// public finding types stay Serialize-only by design.
#[derive(Debug, serde::Deserialize)]
struct Envelope {
    name: String,
    wording_version: u32,
    #[serde(default = "default_risk_area")]
    risk_area: String,
    findings: Vec<FindingDto>,
    answers: serde_json::Value,
    expected: Expected,
}

fn default_risk_area() -> String {
    "none".to_string()
}

#[derive(Debug, serde::Deserialize)]
struct FindingDto {
    rule_id: String,
    severity: String,
    confidence: String,
    #[allow(dead_code)]
    file: String,
    #[allow(dead_code)]
    line: u32,
    #[allow(dead_code)]
    message: String,
}

#[derive(Debug, serde::Deserialize)]
struct Expected {
    verdict: Option<String>,
    post_gate: Option<Vec<PostGate>>,
    error: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct PostGate {
    rule_id: String,
    severity: String,
}

fn severity_from_str(s: &str) -> Severity {
    match s {
        "info" => Severity::Info,
        "suggestion" => Severity::Suggestion,
        "warning" => Severity::Warning,
        "issue" => Severity::Issue,
        other => panic!("unknown severity in fixture: {other:?}"),
    }
}

fn confidence_from_str(s: &str) -> Confidence {
    match s {
        "certain" => Confidence::Certain,
        "high" => Confidence::High,
        "medium" => Confidence::Medium,
        other => panic!("unknown confidence in fixture: {other:?}"),
    }
}

/// Build a Layer 0 `Finding` from the DTO. Remediation/authority are
/// synthetic filler: the decision gate routes on severity and rule id only.
fn build_finding(dto: &FindingDto) -> Finding {
    Finding {
        rule_id: dto.rule_id.clone(),
        severity: severity_from_str(&dto.severity),
        confidence: confidence_from_str(&dto.confidence),
        file: dto.file.clone(),
        line: dto.line,
        message: dto.message.clone(),
        remediation: "see the rule documentation".into(),
        authority: "https://example.invalid/spec".into(),
        origin: Origin::Rule,
    }
}

fn envelopes(root: &Path) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = fs::read_dir(root)
        .expect("read fixtures/eval")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    paths.sort();
    paths
}

#[test]
fn every_eval_envelope_replays_to_expected_verdict() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/eval");
    let paths = envelopes(&root);
    assert!(
        paths.len() >= 7,
        "calibration corpus shrank: found {} envelopes",
        paths.len()
    );

    for path in paths {
        let raw = fs::read_to_string(&path).expect("read envelope");
        let env: Envelope =
            serde_json::from_str(&raw).unwrap_or_else(|e| panic!("{}: {e}", path.display()));

        // Stale-wording guard: recorded answers are only valid against the
        // question wording they were recorded with. Bump requires replay.
        assert_eq!(
            env.wording_version,
            decision::WORDING_VERSION,
            "{}: envelope wording_version {} does not match decision::WORDING_VERSION {}; \
             re-record fixtures/eval after any question wording change",
            path.display(),
            env.wording_version,
            decision::WORDING_VERSION
        );

        // The envelope name must match its filename for traceability.
        let stem = path.file_stem().unwrap().to_str().unwrap();
        assert_eq!(env.name, stem, "envelope name must match filename");

        // Arrange: pinned policy, never policy::load.
        let policy = Policy::default();
        let mut findings: Vec<Finding> = env.findings.iter().map(build_finding).collect();

        if let Some(expected_error) = &env.expected.error {
            // Whole-call degrade semantics: a malformed per-finding answer
            // fails parse_answers so the run continues Layer 0 only.
            let err = decision::parse_answers(&env.answers)
                .expect_err("malformed envelope must fail to parse");
            assert!(
                err.to_string().contains(expected_error),
                "{}: parse error {:?} does not mention {expected_error:?}",
                path.display(),
                err
            );
            continue;
        }

        // Act: parse, then gate.
        let risk_area = decision::RiskArea::parse(&env.risk_area)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let answers = decision::parse_answers(&env.answers)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let verdict = policy.apply_gate(&mut findings, risk_area, Some(&answers));

        // Assert: verdict, then post-gate findings (rule id + severity).
        let expected_verdict = env.expected.verdict.as_deref().expect("expected verdict");
        let expected_verdict = match expected_verdict {
            "approve" => Verdict::Approve,
            "request_changes" => Verdict::RequestChanges,
            "needs_human" => Verdict::NeedsHuman,
            other => panic!("{}: unknown verdict {other:?}", path.display()),
        };
        assert_eq!(verdict, expected_verdict, "case {}", env.name);

        let post_gate = env
            .expected
            .post_gate
            .as_deref()
            .expect("expected post_gate");
        assert_eq!(
            findings.len(),
            post_gate.len(),
            "case {}: post-gate finding count",
            env.name
        );
        for (finding, expected) in findings.iter().zip(post_gate) {
            assert_eq!(finding.rule_id, expected.rule_id, "case {}", env.name);
            assert_eq!(
                finding.severity,
                severity_from_str(&expected.severity),
                "case {}: severity for {}",
                env.name,
                expected.rule_id
            );
        }
    }
}

/// The corpus must cover both fail-safe paths of the gate: an answer-count
/// mismatch keeps everything, and a malformed finding answer errors the
/// whole call. Guards against silently losing corpus cases.
#[test]
fn corpus_covers_count_mismatch_and_malformed_finding() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/eval");
    let names: Vec<String> = envelopes(&root)
        .into_iter()
        .map(|p| p.file_stem().unwrap().to_string_lossy().into_owned())
        .collect();
    assert!(names.contains(&"count-mismatch".to_string()), "{names:?}");
    assert!(
        names.contains(&"malformed-finding".to_string()),
        "{names:?}"
    );

    // Sanity on the count-mismatch envelope: exactly one finding_<i>
    // answer against two recorded findings (the fail-safe shape).
    let raw = fs::read_to_string(root.join("count-mismatch.json")).unwrap();
    let env: Envelope = serde_json::from_str(&raw).unwrap();
    assert_eq!(env.findings.len(), 2);
    assert_eq!(
        env.answers
            .get("finding_0")
            .and_then(|a| a.get("choice"))
            .and_then(serde_json::Value::as_str),
        Some("drop")
    );
    assert!(env.answers.get("finding_1").is_none());
}
