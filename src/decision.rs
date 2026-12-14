// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Layer 1: Clef 2 decision-model client over Cloudflare Workers AI.
//!
//! Transport mirrors the production client in
//! clouatre-labs/decisions-judge-mcp (`providers/clef.mjs`): POST to
//! `https://api.cloudflare.com/client/v4/accounts/{account_id}/ai/run/@cf/cloudflare/clef-2`
//! with `Authorization: Bearer CLOUDFLARE_API_TOKEN` and a flat body
//! `{model, state, questions}` where `model` is the `"clef-2"` selector.
//! The response is unwrapped from Cloudflare's REST envelope
//! `result.answers` (guarded by `success: true`).
//!
//! One call, no retries, no fallback chain. Missing credentials or a
//! failed call degrade to Layer 0 only (SPEC §8.4).

use crate::diff::ChangedFile;
use crate::findings::Finding;
use serde_json::{Value, json};
use std::time::Duration;

/// Model selector sent in the request body (verified against clef.mjs).
const MODEL_SELECTOR: &str = "clef-2";
/// Cloudflare Workers AI route for the Clef 2 model.
const MODEL_ROUTE: &str = "@cf/cloudflare/clef-2";
/// Hard timeout for the decision call (SPEC §8.4: 10 s).
const TIMEOUT_SECS: u64 = 10;
/// Byte cap on redacted added-line content per file in the state payload.
const MAX_BYTES_PER_FILE: usize = 4 * 1024;
/// Byte cap on redacted added-line content across the whole payload.
const MAX_BYTES_TOTAL: usize = 32 * 1024;

/// Version stamp for the question wording (SPEC §8.2). Bumped whenever the
/// instruction text in `build_questions` changes; eval envelopes recorded
/// against a wording version are replayed only against the same version.
pub const WORDING_VERSION: u32 = 1;

/// Cloudflare credentials for the decision layer.
pub struct Credentials {
    pub token: String,
    pub account_id: String,
}

/// Build credentials from raw env values; missing or empty values yield
/// `None` (the decision layer is skipped, not an error).
pub fn credentials_from(token: Option<String>, account_id: Option<String>) -> Option<Credentials> {
    let token = token.filter(|t| !t.trim().is_empty())?;
    let account_id = account_id.filter(|a| !a.trim().is_empty())?;
    Some(Credentials {
        token: token.trim().to_string(),
        account_id: account_id.trim().to_string(),
    })
}

/// Read `CLOUDFLARE_API_TOKEN` + `CLOUDFLARE_ACCOUNT_ID` from the environment.
pub fn credentials() -> Option<Credentials> {
    credentials_from(
        std::env::var("CLOUDFLARE_API_TOKEN").ok(),
        std::env::var("CLOUDFLARE_ACCOUNT_ID").ok(),
    )
}

/// Outcome of the decision-layer step for one review run.
#[derive(Debug)]
pub enum DecisionLayer {
    /// No credentials (or `--no-model`): Layer 0 only, supported mode.
    Skipped,
    /// The call succeeded; typed answers with probabilities are attached.
    Active(DecisionAnswers),
    /// The call failed; a warning is carried and the run continues keyless.
    Failed(String),
}

impl DecisionLayer {
    /// Report header line per SPEC §8.4.
    pub fn header(&self) -> String {
        match self {
            DecisionLayer::Skipped => "decision layer: skipped (no key)".to_string(),
            DecisionLayer::Active(_) => {
                "decision layer: on — diff sent to Cloudflare Workers AI".to_string()
            }
            DecisionLayer::Failed(warning) => {
                format!("decision layer: skipped ({warning})")
            }
        }
    }

    pub fn answers(&self) -> Option<&DecisionAnswers> {
        match self {
            DecisionLayer::Active(a) => Some(a),
            _ => None,
        }
    }
}

/// Risk areas asked of the model (SPEC §8.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RiskArea {
    None,
    Money,
    Auth,
    Ci,
    Data,
    Other,
}

impl RiskArea {
    pub fn as_str(self) -> &'static str {
        match self {
            RiskArea::None => "none",
            RiskArea::Money => "money",
            RiskArea::Auth => "auth",
            RiskArea::Ci => "ci",
            RiskArea::Data => "data",
            RiskArea::Other => "other",
        }
    }

    fn parse(s: &str) -> anyhow::Result<Self> {
        match s {
            "none" => Ok(RiskArea::None),
            "money" => Ok(RiskArea::Money),
            "auth" => Ok(RiskArea::Auth),
            "ci" => Ok(RiskArea::Ci),
            "data" => Ok(RiskArea::Data),
            "other" => Ok(RiskArea::Other),
            other => Err(anyhow::anyhow!("unknown risk_area choice: {other:?}")),
        }
    }
}

/// Scored impact severity levels (SPEC §8.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImpactSeverity {
    Routine,
    Degraded,
    Severe,
}

impl ImpactSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            ImpactSeverity::Routine => "routine",
            ImpactSeverity::Degraded => "degraded",
            ImpactSeverity::Severe => "severe",
        }
    }

    fn parse(s: &str) -> anyhow::Result<Self> {
        match s {
            "routine" => Ok(ImpactSeverity::Routine),
            "degraded" => Ok(ImpactSeverity::Degraded),
            "severe" => Ok(ImpactSeverity::Severe),
            other => Err(anyhow::anyhow!("unknown impact_severity level: {other:?}")),
        }
    }
}

/// Parsed keep/drop/escalate choice from a per-finding answer. The gate
/// routes on this directly; probabilities only supplement it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    Keep,
    Drop,
    Escalate,
}

impl Choice {
    fn parse(s: &str) -> anyhow::Result<Self> {
        match s {
            "keep" => Ok(Choice::Keep),
            "drop" => Ok(Choice::Drop),
            "escalate" => Ok(Choice::Escalate),
            other => Err(anyhow::anyhow!("unknown finding choice: {other:?}")),
        }
    }
}

/// Per-finding decision from the generated keep/drop/escalate question.
#[derive(Debug, Clone)]
pub struct FindingDecision {
    /// The model's explicit selection; the authoritative gate signal.
    pub choice: Choice,
    /// `probabilities.keep` when the envelope provides it; otherwise a
    /// confidence-derived value for `keep` (1.0 when absent) and 1.0 for
    /// `drop`/`escalate` (the choice routes those, not a complement).
    pub keep: f64,
}

/// Typed answers parsed from the `result.answers` envelope, each with its
/// probability.
#[derive(Debug, Clone)]
pub struct DecisionAnswers {
    pub risk_area: (RiskArea, f64),
    pub needs_human: f64,
    pub impact_severity: (ImpactSeverity, f64),
    pub blocker_confirm: f64,
    /// Informational noul probabilities for the report (SPEC §8.2);
    /// missing answers default to 0.0 and never affect gate verdicts.
    pub money_paths: f64,
    pub idempotency_risk: f64,
    pub missing_dependency: f64,
    pub schedule_conflict: f64,
    /// One decision per Layer 0 finding, in finding order (gate
    /// keep/drop/escalate routing on the model's explicit choice). Empty when the run
    /// had no findings or the envelope omitted the per-finding answers
    /// (in which case every finding is kept).
    pub finding_decisions: Vec<FindingDecision>,
}

/// Build the minimal request state: diff shape (paths, hunk headers, line
/// counts) plus capped, secret-redacted added lines per file — never raw
/// file contents. Files whose hunks retain no added lines degrade to the
/// metadata-only summary. Truncation from the byte caps is marked with a
/// boolean at the file and diff level.
pub fn build_state(files: &[ChangedFile], findings: &[Finding]) -> Value {
    let mut total_bytes = 0usize;
    let mut diff_truncated = false;
    let file_summaries: Vec<Value> = files
        .iter()
        .map(|f| {
            let added: usize = f.hunks.iter().map(|h| h.added).sum();
            let removed: usize = f.hunks.iter().map(|h| h.removed).sum();
            let headers: Vec<&str> = f.hunks.iter().map(|h| h.header.as_str()).collect();
            let mut summary = json!({
                "path": f.path,
                "added": added,
                "removed": removed,
                "hunks": headers,
            });
            // Retained added lines: redacted, then byte-capped (4 KiB per
            // file, 32 KiB total). Redaction runs before any capping or
            // serialization so no secret leaves the process.
            let mut lines: Vec<String> = Vec::new();
            let mut file_bytes = 0usize;
            let mut truncated = false;
            for hunk in &f.hunks {
                for line in &hunk.added_lines {
                    let line = crate::rules::secrets::redact_patterns(line);
                    let len = line.len();
                    if file_bytes + len > MAX_BYTES_PER_FILE || total_bytes + len > MAX_BYTES_TOTAL
                    {
                        truncated = true;
                        break;
                    }
                    file_bytes += len;
                    total_bytes += len;
                    lines.push(line);
                }
            }
            if truncated {
                diff_truncated = true;
            }
            if !lines.is_empty() {
                summary["added_lines"] = json!(lines);
                summary["truncated"] = json!(truncated);
            }
            summary
        })
        .collect();
    let findings_json: Vec<Value> = findings
        .iter()
        .map(|f| serde_json::to_value(f).unwrap_or_else(|_| json!({"rule_id": f.rule_id})))
        .collect();
    json!({
        "diff": {
            "files": file_summaries,
            "truncated": diff_truncated,
        },
        "findings": findings_json,
        "context": {
            "file_count": files.len(),
            "wording_version": WORDING_VERSION,
        },
    })
}

/// Build the core questions per SPEC §8.2. `blocker_confirm` references the
/// Layer 0 findings by id so the model judges actual findings.
///
/// The questions object contains ONLY question specs: the Clef API rejects
/// any extra key with HTTP 422. The wording stamp therefore lives in the
/// state (`context.wording_version`), set by `build_state`.
pub fn build_questions(findings: &[Finding]) -> Value {
    let findings_list = if findings.is_empty() {
        "none".to_string()
    } else {
        findings
            .iter()
            .map(|f| format!("{} at {}:{} ({})", f.rule_id, f.file, f.line, f.severity))
            .collect::<Vec<_>>()
            .join("; ")
    };
    let mut questions = json!({
        "risk_area": {
            "type": "choice",
            "instructions": "Which risk area best describes this diff?",
            "criteria": {
                "none": null, "money": null, "auth": null,
                "ci": null, "data": null, "other": null,
            },
        },
        "needs_human": {
            "type": "noul",
            "instructions": "Should a human reviewer approve this diff before it merges?",
        },
        "impact_severity": {
            "type": "score",
            "instructions": "How severe is the impact if this diff is flawed?",
            "criteria": ["routine", "degraded", "severe"],
        },
        "blocker_confirm": {
            "type": "noul",
            "instructions": format!(
                "Is any of these Layer 0 findings a merge blocker? Findings: {findings_list}"
            ),
        },
        "money_paths": {
            "type": "noul",
            "instructions":
                "Does this diff add or modify a path that moves, holds, or values money or tokens?",
        },
        "idempotency_risk": {
            "type": "noul",
            "instructions": "Can re-running this change duplicate a payment, transfer, or side effect?",
        },
        "missing_dependency": {
            "type": "noul",
            "instructions": "Does this diff call a function, service, or package that is not defined, imported, or declared anywhere in the diff?",
        },
        "schedule_conflict": {
            "type": "noul",
            "instructions": "Does the cron schedule combine day-of-month and day-of-week fields such that the job fires more often than intended?",
        },
    });
    // M3: one keep/drop/escalate choice question per Layer 0 finding,
    // instructions quoting the finding so the model judges the actual
    // text. The policy table ([gate] drop/escalate_threshold) decides
    // the outcome; answers are keyed `finding_<i>` in finding order.
    for (i, f) in findings.iter().enumerate() {
        questions[format!("finding_{i}")] = json!({
            "type": "choice",
            "instructions": format!(
                "For the finding {}: {} (at {}:{}), should it be kept, dropped, or escalated?",
                f.rule_id, f.message, f.file, f.line
            ),
            "criteria": {
                "keep": null, "drop": null, "escalate": null,
            },
        });
    }
    questions
}

/// Best-effort probability for a choice/score answer: `confidence`, then the
/// selected entry of `probabilities`, then 1.0.
fn answer_probability(answer: &Value, selected: &str) -> Option<f64> {
    if let Some(c) = answer.get("confidence").and_then(Value::as_f64) {
        return Some(c);
    }
    if let Some(p) = answer
        .get("probabilities")
        .and_then(|p| p.get(selected))
        .and_then(Value::as_f64)
    {
        return Some(p);
    }
    None
}

/// Keep-probability for a per-finding choice answer: the `keep` entry of
/// `probabilities` when present; otherwise the `confidence` for a `keep`
/// selection (1.0 when absent). For `drop`/`escalate` no keep value is
/// derived from confidence — the choice itself routes the gate, so
/// inverting the confidence (the old behavior) is neither needed nor used.
fn keep_probability(answer: &Value, choice: Choice) -> f64 {
    if let Some(p) = answer
        .get("probabilities")
        .and_then(|p| p.get("keep"))
        .and_then(Value::as_f64)
    {
        return p;
    }
    match choice {
        Choice::Keep => answer
            .get("confidence")
            .and_then(Value::as_f64)
            .unwrap_or(1.0),
        Choice::Drop | Choice::Escalate => 1.0,
    }
}

/// Informational noul probability; missing answers default to 0.0 (these
/// four §8.2 questions inform the report and never gate the verdict).
fn informational_noul(answers: &Value, key: &str) -> f64 {
    answers
        .get(key)
        .and_then(|a| a.get("noul"))
        .and_then(Value::as_f64)
        .unwrap_or(0.0)
}

/// Parse the `result.answers` object into typed answers. Errors on missing
/// or malformed core answers; probabilities fall back to 1.0 when the
/// envelope omits confidence (the selection itself is authoritative).
/// Per-finding answers (`finding_<i>`) are collected in order; a missing
/// or malformed one degrades the whole call so the gate keeps every
/// finding (SPEC §8.4 semantics).
pub fn parse_answers(answers: &Value) -> anyhow::Result<DecisionAnswers> {
    let risk_answer = answers
        .get("risk_area")
        .ok_or_else(|| anyhow::anyhow!("missing risk_area answer"))?;
    let risk_choice = risk_answer
        .get("choice")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("risk_area answer missing choice"))?;
    let risk_area = (
        RiskArea::parse(risk_choice)?,
        answer_probability(risk_answer, risk_choice).unwrap_or(1.0),
    );

    let needs_human = answers
        .get("needs_human")
        .and_then(|a| a.get("noul"))
        .and_then(Value::as_f64)
        .ok_or_else(|| anyhow::anyhow!("needs_human answer missing noul probability"))?;

    let severity_answer = answers
        .get("impact_severity")
        .ok_or_else(|| anyhow::anyhow!("missing impact_severity answer"))?;
    let severity_level = match severity_answer.get("score") {
        Some(Value::String(s)) => s.clone(),
        Some(v) => {
            let idx = v
                .as_f64()
                .ok_or_else(|| anyhow::anyhow!("impact_severity answer missing score level"))?;
            const CRITERIA: [ImpactSeverity; 3] = [
                ImpactSeverity::Routine,
                ImpactSeverity::Degraded,
                ImpactSeverity::Severe,
            ];
            let idx = (idx.round() as usize).min(2);
            CRITERIA[idx].as_str().to_string()
        }
        None => anyhow::bail!("impact_severity answer missing score level"),
    };
    let impact_severity = (
        ImpactSeverity::parse(&severity_level)?,
        answer_probability(severity_answer, &severity_level).unwrap_or(1.0),
    );

    let blocker_confirm = answers
        .get("blocker_confirm")
        .and_then(|a| a.get("noul"))
        .and_then(Value::as_f64)
        .ok_or_else(|| anyhow::anyhow!("blocker_confirm answer missing noul probability"))?;

    let mut finding_decisions = Vec::new();
    for idx in 0.. {
        let Some(a) = answers.get(format!("finding_{idx}")) else {
            break;
        };
        let choice_str = a
            .get("choice")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("finding_{idx} answer missing choice"))?;
        let choice = Choice::parse(choice_str)?;
        finding_decisions.push(FindingDecision {
            choice,
            keep: keep_probability(a, choice),
        });
    }

    Ok(DecisionAnswers {
        risk_area,
        needs_human,
        impact_severity,
        blocker_confirm,
        money_paths: informational_noul(answers, "money_paths"),
        idempotency_risk: informational_noul(answers, "idempotency_risk"),
        missing_dependency: informational_noul(answers, "missing_dependency"),
        schedule_conflict: informational_noul(answers, "schedule_conflict"),
        finding_decisions,
    })
}

/// Replace token and account id occurrences so secrets never surface in
/// error strings.
fn redact(text: &str, creds: &Credentials) -> String {
    text.replace(&creds.token, "[redacted]")
        .replace(&creds.account_id, "[redacted]")
}

/// Run the single decision call. One attempt, 10 s timeout, no retries.
/// Returns parsed answers or a redacted warning string.
pub fn call(
    creds: &Credentials,
    state: &Value,
    questions: &Value,
) -> Result<DecisionAnswers, String> {
    let run = || -> anyhow::Result<DecisionAnswers> {
        let url = format!(
            "https://api.cloudflare.com/client/v4/accounts/{}/ai/run/{MODEL_ROUTE}",
            creds.account_id
        );
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(TIMEOUT_SECS)))
            .build()
            .new_agent();
        let body = json!({
            "model": MODEL_SELECTOR,
            "state": state,
            "questions": questions,
        });
        let mut response = agent
            .post(&url)
            .header("Authorization", &format!("Bearer {}", creds.token))
            .header("Content-Type", "application/json")
            .send_json(body)
            .map_err(|e| anyhow::anyhow!(redact(&e.to_string(), creds)))?;
        let payload: Value = response
            .body_mut()
            .read_json()
            .map_err(|e| anyhow::anyhow!(redact(&e.to_string(), creds)))?;
        if payload.get("success").and_then(Value::as_bool) != Some(true) {
            anyhow::bail!(redact(
                "cloudflare returned an unexpected response envelope",
                creds
            ));
        }
        let answers = payload
            .get("result")
            .and_then(|r| r.get("answers"))
            .ok_or_else(|| anyhow::anyhow!("response missing result.answers"))?;
        parse_answers(answers)
    };
    run().map_err(|e| redact(&e.to_string(), creds))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_canned_envelope() {
        let answers: Value = serde_json::from_str(
            r#"{
                "risk_area": {"type": "choice", "choice": "money", "confidence": 0.94,
                              "probabilities": {"money": 0.94, "none": 0.04, "auth": 0.01,
                                                "ci": 0.005, "data": 0.005, "other": 0.0}},
                "needs_human": {"type": "noul", "noul": 0.88},
                "impact_severity": {"type": "score", "score": "severe", "confidence": 0.81},
                "blocker_confirm": {"type": "noul", "noul": 0.12}
            }"#,
        )
        .unwrap();
        let parsed = parse_answers(&answers).unwrap();
        assert_eq!(parsed.risk_area, (RiskArea::Money, 0.94));
        assert!((parsed.needs_human - 0.88).abs() < f64::EPSILON);
        assert_eq!(parsed.impact_severity, (ImpactSeverity::Severe, 0.81));
        assert!((parsed.blocker_confirm - 0.12).abs() < f64::EPSILON);
    }

    #[test]
    fn falls_back_to_probabilities_when_confidence_missing() {
        let answers: Value = serde_json::from_str(
            r#"{
                "risk_area": {"type": "choice", "choice": "auth",
                              "probabilities": {"auth": 0.7, "none": 0.3}},
                "needs_human": {"type": "noul", "noul": 0.1},
                "impact_severity": {"type": "score", "score": "routine"},
                "blocker_confirm": {"type": "noul", "noul": 0.0}
            }"#,
        )
        .unwrap();
        let parsed = parse_answers(&answers).unwrap();
        assert_eq!(parsed.risk_area, (RiskArea::Auth, 0.7));
        assert_eq!(parsed.impact_severity, (ImpactSeverity::Routine, 1.0));
    }

    #[test]
    fn parses_numeric_score_envelope() {
        let answers: Value = serde_json::from_str(
            r#"{
                "risk_area": {"type": "choice", "choice": "money", "confidence": 0.94},
                "needs_human": {"type": "noul", "noul": 0.88},
                "impact_severity": {"type": "score", "score": 2.906, "legend": {},
                                    "probabilities": {"0": 0.0107, "1": 0.019, "2": 0.9463},
                                    "confidence": 0.8622},
                "blocker_confirm": {"type": "noul", "noul": 0.12}
            }"#,
        )
        .unwrap();
        let parsed = parse_answers(&answers).unwrap();
        assert_eq!(parsed.impact_severity, (ImpactSeverity::Severe, 0.8622));
    }

    #[test]
    fn numeric_score_out_of_range_clamps_to_severe() {
        let answers: Value = serde_json::from_str(
            r#"{
                "risk_area": {"type": "choice", "choice": "none"},
                "needs_human": {"type": "noul", "noul": 0.0},
                "impact_severity": {"type": "score", "score": 9.9},
                "blocker_confirm": {"type": "noul", "noul": 0.0}
            }"#,
        )
        .unwrap();
        let parsed = parse_answers(&answers).unwrap();
        assert_eq!(parsed.impact_severity, (ImpactSeverity::Severe, 1.0));
    }

    #[test]
    fn errors_on_missing_or_unknown_answers() {
        // Missing core question.
        let partial = json!({"risk_area": {"type": "choice", "choice": "none"}});
        assert!(parse_answers(&partial).is_err());
        // Unknown choice option.
        let unknown = json!({"risk_area": {"type": "choice", "choice": "banana"}});
        assert!(parse_answers(&unknown).is_err());
    }

    #[test]
    fn credentials_require_both_env_vars() {
        assert!(credentials_from(None, Some("acct".into())).is_none());
        assert!(credentials_from(Some("tok".into()), None).is_none());
        assert!(credentials_from(Some(String::new()), Some("acct".into())).is_none());
        let c = credentials_from(Some("tok".into()), Some("acct".into()));
        assert!(c.is_some());
    }

    #[test]
    fn redact_strips_secrets_from_error_text() {
        let creds = Credentials {
            token: "s3cret".into(),
            account_id: "acct123".into(),
        };
        let text =
            "POST https://api.cloudflare.com/client/v4/accounts/acct123/ai/run failed with s3cret";
        let out = redact(text, &creds);
        assert!(!out.contains("s3cret"));
        assert!(!out.contains("acct123"));
    }

    #[test]
    fn state_and_questions_are_well_formed() {
        let files = vec![ChangedFile {
            path: "src/a.rs".into(),
            hunks: vec![crate::diff::Hunk {
                header: "@@ -1,3 +1,4 @@".into(),
                added: 4,
                removed: 1,
                added_lines: vec!["let x = 1;".into()],
            }],
        }];
        let findings = vec![Finding {
            rule_id: "test/rule".into(),
            severity: crate::findings::Severity::Warning,
            confidence: crate::findings::Confidence::High,
            file: "src/a.rs".into(),
            line: 2,
            message: "m".into(),
            remediation: "r".into(),
            authority: "https://example.test".into(),
            origin: crate::findings::Origin::Rule,
        }];
        let state = build_state(&files, &findings);
        assert_eq!(state["context"]["file_count"], 1);
        assert_eq!(state["diff"]["files"][0]["path"], "src/a.rs");
        assert_eq!(state["diff"]["files"][0]["added"], 4);
        assert_eq!(state["findings"][0]["rule_id"], "test/rule");
        let questions = build_questions(&findings);
        assert_eq!(questions["risk_area"]["type"], "choice");
        assert_eq!(questions["needs_human"]["type"], "noul");
        assert_eq!(questions["impact_severity"]["criteria"][2], "severe");
        let instructions = questions["blocker_confirm"]["instructions"]
            .as_str()
            .unwrap();
        assert!(instructions.contains("test/rule"));
        // M3: one keep/drop/escalate question per finding, quoting it.
        let q = &questions["finding_0"];
        assert_eq!(q["type"], "choice");
        let instructions = q["instructions"].as_str().unwrap();
        assert!(instructions.contains("test/rule"));
        assert!(instructions.contains("src/a.rs:2"));
        assert!(q["criteria"].get("keep").is_some());
        assert!(q["criteria"].get("drop").is_some());
        assert!(q["criteria"].get("escalate").is_some());
    }

    #[test]
    fn build_state_includes_capped_redacted_lines_and_marks_truncation() {
        // A secret-shaped token must not survive into the state payload.
        let secret_line = format!("{}{}", "ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0");
        let files = vec![ChangedFile {
            path: "src/a.rs".into(),
            hunks: vec![crate::diff::Hunk {
                header: "@@ -1,1 +1,2 @@".into(),
                added: 2,
                removed: 0,
                added_lines: vec![
                    "api_key = \"value\"".replace("value", &secret_line),
                    "let y = 2;".into(),
                ],
            }],
        }];
        let state = build_state(&files, &[]);
        let entry = &state["diff"]["files"][0];
        let lines: Vec<String> = entry["added_lines"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert!(lines.iter().all(|l| !l.contains(&secret_line)));
        assert!(lines[0].contains("[redacted]"));
        assert_eq!(lines[1], "let y = 2;");
        assert_eq!(entry["truncated"], false);
        assert_eq!(state["diff"]["truncated"], false);

        // Per-file byte cap: many long lines force truncation to be marked.
        let long_line = "x".repeat(200);
        let many = (0..100).map(|_| long_line.clone()).collect::<Vec<_>>();
        let big = vec![ChangedFile {
            path: "src/big.rs".into(),
            hunks: vec![crate::diff::Hunk {
                header: "@@ -1,1 +1,101 @@".into(),
                added: 100,
                removed: 0,
                added_lines: many,
            }],
        }];
        let state = build_state(&big, &[]);
        assert_eq!(state["diff"]["files"][0]["truncated"], true);
        assert_eq!(state["diff"]["truncated"], true);
        let total: usize = state["diff"]["files"][0]["added_lines"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().len())
            .sum();
        assert!(total <= 4 * 1024);
    }

    #[test]
    fn build_state_degrades_to_metadata_only_when_no_lines_retained() {
        let files = vec![ChangedFile {
            path: "src/b.rs".into(),
            hunks: vec![crate::diff::Hunk {
                header: "@@ -1,3 +1,3 @@".into(),
                added: 0,
                removed: 2,
                added_lines: Vec::new(),
            }],
        }];
        let state = build_state(&files, &[]);
        let entry = &state["diff"]["files"][0];
        assert!(entry.get("added_lines").is_none());
        assert_eq!(entry["removed"], 2);
        assert_eq!(state["diff"]["truncated"], false);
    }
    #[test]
    fn questions_envelope_stamps_wording_version_and_four_core_questions() {
        let questions = build_questions(&[]);
        let state = build_state(&[], &[]);
        assert_eq!(state["context"]["wording_version"], WORDING_VERSION);
        assert!(
            questions.get("wording_version").is_none(),
            "extra keys in the questions map are rejected by the API with HTTP 422"
        );
        for key in [
            "money_paths",
            "idempotency_risk",
            "missing_dependency",
            "schedule_conflict",
        ] {
            assert_eq!(questions[key]["type"], "noul");
        }
        let money = questions["money_paths"]["instructions"].as_str().unwrap();
        assert!(money.starts_with("Does this diff add or modify a path"));
        // Predicate-positive needs_human wording: yes = approval required.
        let needs = questions["needs_human"]["instructions"].as_str().unwrap();
        assert_eq!(
            needs,
            "Should a human reviewer approve this diff before it merges?"
        );
    }

    #[test]
    fn parses_informational_answers_and_tolerates_missing_ones() {
        let with_all: Value = serde_json::from_str(
            r#"{
                "risk_area": {"type": "choice", "choice": "none"},
                "needs_human": {"type": "noul", "noul": 0.0},
                "impact_severity": {"type": "score", "score": "routine"},
                "blocker_confirm": {"type": "noul", "noul": 0.0},
                "money_paths": {"type": "noul", "noul": 0.9},
                "idempotency_risk": {"type": "noul", "noul": 0.8},
                "missing_dependency": {"type": "noul", "noul": 0.7},
                "schedule_conflict": {"type": "noul", "noul": 0.6}
            }"#,
        )
        .unwrap();
        let parsed = parse_answers(&with_all).unwrap();
        assert!((parsed.money_paths - 0.9).abs() < f64::EPSILON);
        assert!((parsed.idempotency_risk - 0.8).abs() < f64::EPSILON);
        assert!((parsed.missing_dependency - 0.7).abs() < f64::EPSILON);
        assert!((parsed.schedule_conflict - 0.6).abs() < f64::EPSILON);

        let minimal: Value = serde_json::from_str(
            r#"{
                "risk_area": {"type": "choice", "choice": "none"},
                "needs_human": {"type": "noul", "noul": 0.0},
                "impact_severity": {"type": "score", "score": "routine"},
                "blocker_confirm": {"type": "noul", "noul": 0.0}
            }"#,
        )
        .unwrap();
        let parsed = parse_answers(&minimal).unwrap();
        assert_eq!(parsed.money_paths, 0.0);
        assert_eq!(parsed.idempotency_risk, 0.0);
        assert_eq!(parsed.missing_dependency, 0.0);
        assert_eq!(parsed.schedule_conflict, 0.0);
    }
    #[test]
    fn redact_patterns_replaces_secret_shaped_tokens() {
        // Built at runtime so no literal secret-shaped token lands in
        // source (secret-scan hooks would flag it).
        let pat = format!("ghp_{}", "A".repeat(36));
        let text = format!("{pat} and password = \"hunter2hunter2\"");
        let out = crate::rules::secrets::redact_patterns(&text);
        assert!(!out.contains(&pat));
        assert!(!out.contains("hunter2hunter2"));
        assert!(out.contains("[redacted]"));
    }

    #[test]
    fn parses_per_finding_decisions_in_order() {
        let answers: Value = serde_json::from_str(
            r#"{
                "risk_area": {"type": "choice", "choice": "none"},
                "needs_human": {"type": "noul", "noul": 0.0},
                "impact_severity": {"type": "score", "score": "routine"},
                "blocker_confirm": {"type": "noul", "noul": 0.0},
                "finding_0": {"type": "choice", "choice": "drop",
                              "probabilities": {"keep": 0.05, "drop": 0.95}},
                "finding_1": {"type": "choice", "choice": "keep", "confidence": 0.9}
            }"#,
        )
        .unwrap();
        let parsed = parse_answers(&answers).unwrap();
        assert_eq!(parsed.finding_decisions.len(), 2);
        // probabilities.keep is used when the envelope provides it.
        assert_eq!(parsed.finding_decisions[0].choice, Choice::Drop);
        assert!((parsed.finding_decisions[0].keep - 0.05).abs() < f64::EPSILON);
        assert_eq!(parsed.finding_decisions[1].choice, Choice::Keep);
        assert!((parsed.finding_decisions[1].keep - 0.9).abs() < f64::EPSILON);
    }

    #[test]
    fn keep_choice_without_confidence_yields_one_point_zero() {
        let answers: Value = serde_json::from_str(
            r#"{
                "risk_area": {"type": "choice", "choice": "none"},
                "needs_human": {"type": "noul", "noul": 0.0},
                "impact_severity": {"type": "score", "score": "routine"},
                "blocker_confirm": {"type": "noul", "noul": 0.0},
                "finding_0": {"type": "choice", "choice": "keep"}
            }"#,
        )
        .unwrap();
        let parsed = parse_answers(&answers).unwrap();
        assert_eq!(parsed.finding_decisions[0].choice, Choice::Keep);
        assert!((parsed.finding_decisions[0].keep - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn unknown_finding_choice_fails_the_call() {
        let answers: Value = serde_json::from_str(
            r#"{
                "risk_area": {"type": "choice", "choice": "none"},
                "needs_human": {"type": "noul", "noul": 0.0},
                "impact_severity": {"type": "score", "score": "routine"},
                "blocker_confirm": {"type": "noul", "noul": 0.0},
                "finding_0": {"type": "choice", "choice": "banana"}
            }"#,
        )
        .unwrap();
        assert!(parse_answers(&answers).is_err());
    }

    #[test]
    fn malformed_per_finding_answer_fails_the_call() {
        let answers: Value = serde_json::from_str(
            r#"{
                "risk_area": {"type": "choice", "choice": "none"},
                "needs_human": {"type": "noul", "noul": 0.0},
                "impact_severity": {"type": "score", "score": "routine"},
                "blocker_confirm": {"type": "noul", "noul": 0.0},
                "finding_0": {"type": "choice"}
            }"#,
        )
        .unwrap();
        assert!(parse_answers(&answers).is_err());
    }
}
