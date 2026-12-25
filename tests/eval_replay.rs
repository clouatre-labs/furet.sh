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
use furet_cli::diff::{ChangedFile, Hunk};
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
    #[serde(default)]
    diff_state: Option<DiffState>,
    findings: Vec<FindingDto>,
    answers: serde_json::Value,
    expected: Expected,
}

fn default_risk_area() -> String {
    "none".to_string()
}

/// Test-private diff-state DTO (AC1): carries the recorded diff shape the
/// decision layer would have seen live, deserialized into `ChangedFile`.
#[derive(Debug, serde::Deserialize)]
struct DiffState {
    files: Vec<DiffFileDto>,
}

#[derive(Debug, serde::Deserialize)]
struct DiffFileDto {
    path: String,
    added: usize,
    removed: usize,
    hunks: Vec<String>,
    #[serde(default)]
    added_lines: Vec<String>,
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

/// Test-local risk-area parsing: mirrors the `RiskArea` variants in
/// `src/decision/classify.rs`. Deliberately not a public `FromStr` —
/// the production path classifies deterministically from the diff.
fn risk_area_from_str(s: &str) -> decision::RiskArea {
    match s {
        "none" => decision::RiskArea::None,
        "money" => decision::RiskArea::Money,
        "auth" => decision::RiskArea::Auth,
        "ci" => decision::RiskArea::Ci,
        "data" => decision::RiskArea::Data,
        other => panic!("unknown risk_area in fixture: {other:?}"),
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

/// Deserialize the envelope's `diff_state` into `ChangedFile`s (one hunk
/// per file, as recorded).
fn changed_files(state: &DiffState) -> Vec<ChangedFile> {
    state
        .files
        .iter()
        .map(|f| ChangedFile {
            path: f.path.clone(),
            hunks: vec![Hunk {
                header: f.hunks.first().cloned().unwrap_or_default(),
                added: f.added,
                removed: f.removed,
                added_lines: f.added_lines.clone(),
                removed_lines: Vec::new(),
            }],
        })
        .collect()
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

        // The recorded diff state must deserialize into the public
        // `ChangedFile` shape and build into a well-formed state payload.
        let files = env
            .diff_state
            .as_ref()
            .map(changed_files)
            .unwrap_or_default();
        let risk_area = risk_area_from_str(&env.risk_area);
        let state = decision::build_state(&files, &findings, risk_area);
        assert_eq!(
            state["context"]["wording_version"],
            decision::WORDING_VERSION,
            "case {}: state wording stamp",
            env.name
        );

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
        let answers = decision::parse_answers(&env.answers)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let (verdict, rejected_drops) = policy.apply_gate(&mut findings, risk_area, Some(&answers));

        // Assert: verdict, rejected drops, then post-gate findings.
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

        // The count-mismatch envelope carries two keep answers matching the
        // two recorded findings, so the count contract is satisfied and the
        // gate applies the keep set. rejected_drops==0 because no drop
        // exists to reject.
        if env.name == "count-mismatch" {
            assert_eq!(rejected_drops, 0, "count-mismatch: no drop to reject");
        }
    }
}

/// Guards corpus coverage of the recorded answer shapes: count-mismatch
/// carries a full two-keep answer set matching its findings (the gate's
/// count contract holds, so it is not a fail-safe case), while
/// malformed-finding covers the gate's error path. Guards against
/// silently losing corpus cases.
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

    // Sanity on the count-mismatch envelope: two finding_<i> keep
    // answers matching the two recorded findings (the fail-safe shape),
    // and a two-file diff_state matching the two findings.
    let raw = fs::read_to_string(root.join("count-mismatch.json")).unwrap();
    let env: Envelope = serde_json::from_str(&raw).unwrap();
    assert_eq!(env.findings.len(), 2);
    for key in ["finding_0", "finding_1"] {
        assert_eq!(
            env.answers
                .get(key)
                .and_then(|a| a.get("choice"))
                .and_then(serde_json::Value::as_str),
            Some("keep"),
            "{key} must record a keep answer"
        );
    }
    let state = env.diff_state.expect("count-mismatch carries diff_state");
    assert_eq!(state.files.len(), 2);
}

/// Diff-state fidelity for the live leg: `build_state` must mark
/// truncation (file and diff level) when added lines exceed the 4 KiB
/// per-file or 32 KiB total caps, and drop the offending lines.
#[test]
fn build_state_marks_truncation_past_byte_caps() {
    // One long line past the per-file cap, and enough files past the
    // total cap that the last file is dropped too.
    let long_line = "x".repeat(5 * 1024);
    let file = |path: &str, lines: &[&str]| ChangedFile {
        path: path.into(),
        hunks: vec![Hunk {
            header: "@@ -1,1 +1,2 @@".into(),
            added: lines.len(),
            removed: 0,
            added_lines: lines.iter().map(|s| (*s).to_string()).collect(),
            removed_lines: Vec::new(),
        }],
    };
    let mut files = vec![
        // One retained line, then a line past the per-file cap.
        file("src/over_per_file.rs", &["let kept = 1;", &long_line]),
        file("src/a.rs", &["let a = 1;"]),
        file("src/b.rs", &["let b = 2;"]),
    ];
    // Fill the 32 KiB total cap after the per-file offender.
    for i in 0..8 {
        files.push(file(&format!("src/fill_{i}.rs"), &[&"y".repeat(4 * 1024)]));
    }
    let state = decision::build_state(&files, &[], decision::RiskArea::None);
    // Per-file offender: the retained line survives, the capped-out line
    // is dropped, and the file is marked truncated.
    let over = &state["diff"]["files"][0];
    assert_eq!(over["added_lines"].as_array().map(Vec::len), Some(1));
    assert_eq!(over["truncated"], true);
    // A file within the caps keeps its line and carries no truncation mark.
    let within = &state["diff"]["files"][1];
    assert_eq!(within["added_lines"].as_array().map(Vec::len), Some(1));
    assert_eq!(
        within.get("truncated"),
        Some(&serde_json::Value::Bool(false))
    );
    assert_eq!(state["diff"]["truncated"], true);
}
