// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! `fixtures/eval/` envelope loading, shared by the offline replay
//! (`tests/eval_replay.rs`) and the live one (`examples/eval-drift.rs`).

use std::fs;
use std::path::{Path, PathBuf};

use furet_cli::decision::{self, Choice, DecisionAnswers};
use furet_cli::diff::{ChangedFile, Hunk};
use furet_cli::findings::{Confidence, Finding, Origin, Severity};

/// Envelope DTO: mirrors `fixtures/eval/*.json` only. The
/// public finding types stay Serialize-only by design.
#[derive(Debug, serde::Deserialize)]
pub struct Envelope {
    pub name: String,
    pub wording_version: u32,
    #[serde(default = "default_risk_area")]
    pub risk_area: String,
    #[serde(default)]
    pub diff_state: Option<DiffState>,
    pub findings: Vec<FindingDto>,
    pub answers: serde_json::Value,
    pub expected: Expected,
}

fn default_risk_area() -> String {
    "none".to_string()
}

/// Diff-state DTO: carries the recorded diff shape the
/// decision layer would have seen live, deserialized into `ChangedFile`.
#[derive(Debug, serde::Deserialize)]
pub struct DiffState {
    pub files: Vec<DiffFileDto>,
}

#[derive(Debug, serde::Deserialize)]
pub struct DiffFileDto {
    pub path: String,
    pub added: usize,
    pub removed: usize,
    pub hunks: Vec<String>,
    #[serde(default)]
    pub added_lines: Vec<String>,
}

#[derive(Debug, serde::Deserialize)]
pub struct FindingDto {
    pub rule_id: String,
    pub severity: String,
    pub confidence: String,
    pub file: String,
    pub line: u32,
    pub message: String,
}

/// The gate outcome (`verdict`, `post_gate`) never depends on the model, so
/// only the offline replay reads it.
#[derive(Debug, serde::Deserialize)]
pub struct Expected {
    #[allow(dead_code)]
    pub verdict: Option<String>,
    #[allow(dead_code)]
    pub post_gate: Option<Vec<PostGate>>,
    pub error: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
#[allow(dead_code)]
pub struct PostGate {
    pub rule_id: String,
    pub severity: String,
}

pub fn severity_from_str(s: &str) -> Severity {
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

/// Local risk-area parsing: mirrors the `RiskArea` variants in
/// `src/decision/classify.rs`. Deliberately not a public `FromStr` —
/// the production path classifies deterministically from the diff.
pub fn risk_area_from_str(s: &str) -> decision::RiskArea {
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
pub fn build_finding(dto: &FindingDto) -> Finding {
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
pub fn changed_files(state: &DiffState) -> Vec<ChangedFile> {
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

pub fn envelopes(root: &Path) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = fs::read_dir(root)
        .expect("read fixtures/eval")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    paths.sort();
    paths
}

/// One live case in the drift report: each finding's live choice against the
/// recorded one, as comma-joined `rule_id:choice` strings.
#[derive(Debug, serde::Serialize)]
pub struct Record {
    pub case: String,
    pub choices: String,
    pub choices_expected: String,
    pub wording_version: u32,
}

impl Record {
    pub fn new(env: &Envelope, live: &DecisionAnswers) -> Self {
        let recorded = decision::parse_answers(&env.answers)
            .unwrap_or_else(|e| panic!("{}: recorded answers: {e}", env.name));
        Self {
            case: env.name.clone(),
            choices: choices(&env.findings, live),
            choices_expected: choices(&env.findings, &recorded),
            wording_version: env.wording_version,
        }
    }

    pub fn drifted(&self) -> bool {
        self.choices != self.choices_expected
    }
}

/// Every finding's choice in order; an unanswered finding reads `missing`.
fn choices(findings: &[FindingDto], answers: &DecisionAnswers) -> String {
    let choice = |i: usize| match answers.finding_decisions.get(i).map(|d| d.choice) {
        Some(Choice::Keep) => "keep",
        Some(Choice::Drop) => "drop",
        Some(Choice::Escalate) => "escalate",
        None => "missing",
    };
    findings
        .iter()
        .enumerate()
        .map(|(i, f)| format!("{}:{}", f.rule_id, choice(i)))
        .collect::<Vec<_>>()
        .join(",")
}
