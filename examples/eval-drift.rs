// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Weekly Clef-2 live replay (SPEC §8.3): replays every `fixtures/eval/`
//! envelope through the real decision path — `build_state` →
//! `build_questions` → `decision::call` → the verdict gate — against the
//! live Workers AI endpoint, and writes a JSON drift report.
//!
//! Exit codes: 0 all cases reproduced, 1 any drift (after all cases are
//! recorded), 2 transport error, 3 wording-version mismatch. A missing
//! credential pair prints `skipped: no credentials` and exits 0, so the
//! workflow degrades cleanly on forks without secrets.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use furet_cli::decision;
use furet_cli::diff::{ChangedFile, Hunk};
use furet_cli::findings::{Confidence, Finding, Origin, Severity};
use furet_cli::policy::{Policy, Verdict};
use serde::Serialize;
use serde_json::json;

/// Test/example-local envelope DTO: mirrors `fixtures/eval/*.json` only.
#[derive(Debug, serde::Deserialize)]
struct Envelope {
    name: String,
    wording_version: u32,
    #[serde(default = "default_risk_area")]
    risk_area: String,
    #[serde(default)]
    diff_state: Option<DiffState>,
    findings: Vec<FindingDto>,
    // Recorded answers are part of the envelope shape but are not
    // replayed here: the live leg takes fresh answers from decision::call.
    #[allow(dead_code)]
    answers: serde_json::Value,
    expected: Expected,
}

fn default_risk_area() -> String {
    "none".to_string()
}

/// Example-local diff-state DTO: the recorded diff shape per envelope.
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
    file: String,
    line: u32,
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

/// One per-case outcome in the drift artifact.
#[derive(Debug, Serialize)]
struct Record {
    case: String,
    verdict: String,
    expected: String,
    wording_version: u32,
}

/// Example-local risk-area parsing: mirrors the `RiskArea` variants in
/// `src/decision/classify.rs`; no public `FromStr` by design.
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

fn verdict_str(v: Verdict) -> &'static str {
    match v {
        Verdict::Approve => "approve",
        Verdict::RequestChanges => "request_changes",
        Verdict::NeedsHuman => "needs_human",
    }
}

fn main() -> ExitCode {
    let Some(out_path) = std::env::args().nth(1) else {
        eprintln!("usage: eval-drift <drift.json>");
        return ExitCode::from(2);
    };
    let Some(creds) = decision::credentials() else {
        println!("skipped: no credentials");
        return ExitCode::SUCCESS;
    };

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/eval");
    let mut loaded = Vec::new();
    for path in envelopes(&root) {
        let raw = fs::read_to_string(&path).expect("read envelope");
        let env: Envelope =
            serde_json::from_str(&raw).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        // Wording guard runs before ANY HTTP call: stale answers never
        // reach the live endpoint (exit 3).
        if env.wording_version != decision::WORDING_VERSION {
            eprintln!(
                "{}: envelope wording_version {} does not match decision::WORDING_VERSION {}; \
                 re-record fixtures/eval",
                path.display(),
                env.wording_version,
                decision::WORDING_VERSION
            );
            return ExitCode::from(3);
        }
        let stem = path.file_stem().unwrap().to_str().unwrap().to_string();
        assert_eq!(env.name, stem, "envelope name must match filename");
        loaded.push(env);
    }

    let policy = Policy::default();
    let mut records = Vec::new();
    let mut drifted = 0usize;
    for env in &loaded {
        let mut findings: Vec<Finding> = env.findings.iter().map(build_finding).collect();
        let files = env
            .diff_state
            .as_ref()
            .map(changed_files)
            .unwrap_or_default();
        let risk_area = risk_area_from_str(&env.risk_area);
        let state = decision::build_state(&files, &findings, risk_area);
        let questions = decision::build_questions(&findings);

        // One POST, 10 s timeout, no retry; errors are redacted.
        let answers = match decision::call(&creds, &state, &questions) {
            Ok(a) => a,
            Err(warning) => {
                if env.expected.error.is_some() {
                    // Expected whole-call failure reproduced.
                    records.push(Record {
                        case: env.name.clone(),
                        verdict: "error".into(),
                        expected: "error".into(),
                        wording_version: env.wording_version,
                    });
                    continue;
                }
                eprintln!("{}: decision call failed: {warning}", env.name);
                return ExitCode::from(2);
            }
        };

        if env.expected.error.is_some() {
            // A malformed envelope must fail the whole call; a success is
            // drift in the degrade semantics.
            eprintln!("{}: expected a call error but the call succeeded", env.name);
            drifted += 1;
            records.push(Record {
                case: env.name.clone(),
                verdict: "unexpected_success".into(),
                expected: "error".into(),
                wording_version: env.wording_version,
            });
            continue;
        }

        let (verdict, _rejected_drops) =
            policy.apply_gate(&mut findings, risk_area, Some(&answers));
        let actual = verdict_str(verdict);
        let expected_verdict = env.expected.verdict.as_deref().unwrap_or_default();
        let mut case_drifted = actual != expected_verdict;

        // Post-gate fidelity: rule id + severity in order.
        let post_gate = env.expected.post_gate.as_deref().unwrap_or_default();
        if findings.len() != post_gate.len() {
            case_drifted = true;
        }
        for (finding, expected) in findings.iter().zip(post_gate) {
            if finding.rule_id != expected.rule_id
                || finding.severity != severity_from_str(&expected.severity)
            {
                case_drifted = true;
            }
        }
        if case_drifted {
            drifted += 1;
        }
        records.push(Record {
            case: env.name.clone(),
            verdict: actual.into(),
            expected: expected_verdict.into(),
            wording_version: env.wording_version,
        });
    }

    let total = records.len();
    let report = json!({
        "records": records,
        "drift_summary": {"total": total, "drifted": drifted},
    });
    fs::write(
        &out_path,
        serde_json::to_string_pretty(&report).unwrap() + "\n",
    )
    .unwrap_or_else(|e| panic!("write {out_path}: {e}"));
    println!("eval-drift: {drifted} drifted of {total} cases");

    if drifted > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}
