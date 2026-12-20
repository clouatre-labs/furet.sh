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
use serde::{Deserialize, Serialize};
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
/// Clef 2 accepts 1 to 64 questions per request (Workers AI model page).
const MAX_QUESTIONS: usize = 64;

/// Version stamp for the question wording (SPEC §8.2). Bumped whenever the
/// instruction text in `build_questions` changes; eval envelopes recorded
/// against a wording version are replayed only against the same version.
pub const WORDING_VERSION: u32 = 2;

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
    /// Layer 0 only, supported mode; carries the reason (`no key`,
    /// `--no-model`, or `no findings`).
    Skipped(&'static str),
    /// The call succeeded; typed answers with probabilities are attached.
    Active(DecisionAnswers),
    /// The call failed; a warning is carried and the run continues keyless.
    Failed(String),
}

impl DecisionLayer {
    /// Report header line per SPEC §8.4.
    pub fn header(&self) -> String {
        match self {
            DecisionLayer::Skipped(reason) => format!("decision layer: skipped ({reason})"),
            DecisionLayer::Active(_) => {
                "decision layer: on — diff sent to Cloudflare Workers AI".to_string()
            }
            DecisionLayer::Failed(warning) => {
                format!("decision layer: failed ({warning})")
            }
        }
    }

    pub fn answers(&self) -> Option<&DecisionAnswers> {
        match self {
            DecisionLayer::Active(a) => Some(a),
            _ => None,
        }
    }

    /// Short machine-readable outcome for JSON/SARIF reports (issue #101):
    /// whether the decision layer ran, failed, or was skipped.
    pub fn status(&self) -> &'static str {
        match self {
            DecisionLayer::Skipped(_) => "skipped",
            DecisionLayer::Active(_) => "ran",
            DecisionLayer::Failed(_) => "failed",
        }
    }
}

/// Risk areas classified deterministically from changed paths and added lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RiskArea {
    None,
    Money,
    Auth,
    Ci,
    Data,
}

impl RiskArea {
    pub fn as_str(self) -> &'static str {
        match self {
            RiskArea::None => "none",
            RiskArea::Money => "money",
            RiskArea::Auth => "auth",
            RiskArea::Ci => "ci",
            RiskArea::Data => "data",
        }
    }
}

/// Deterministically classify the diff's risk area from file paths and added lines.
///
/// Priority order: `Money` > `Auth` > `Ci` > `Data` > `None`.
pub fn classify_risk_area(files: &[ChangedFile]) -> RiskArea {
    const MONEY_TERMS: &[&str] = &[
        "pay", "payment", "payments", "payout", "payouts", "charge", "refund", "wei", "billing",
        "invoice", "stripe", "ledger",
    ];
    const AUTH_TERMS: &[&str] = &[
        "auth",
        "oauth",
        "jwt",
        "rbac",
        "acl",
        "credential",
        "credentials",
        "session",
        "sessions",
    ];
    const DATA_TERMS: &[&str] = &["migration", "migrations", "schema", "schemas", "database"];

    let has_token = |haystack: &str, terms: &[&str]| -> bool {
        haystack
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|tok| terms.contains(&tok))
    };

    let mut has_auth = false;
    let mut has_ci = false;
    let mut has_data = false;

    for f in files {
        let path = f.path.to_ascii_lowercase();
        if has_token(&path, MONEY_TERMS)
            || f.hunks
                .iter()
                .flat_map(|h| h.added_lines.iter())
                .any(|line| has_token(&line.to_ascii_lowercase(), MONEY_TERMS))
        {
            return RiskArea::Money;
        }
        if !has_auth
            && (has_token(&path, AUTH_TERMS)
                || f.hunks
                    .iter()
                    .flat_map(|h| h.added_lines.iter())
                    .any(|line| has_token(&line.to_ascii_lowercase(), AUTH_TERMS)))
        {
            has_auth = true;
        }
        if !has_ci && path.starts_with(".github/workflows/") {
            has_ci = true;
        }
        if !has_data && (has_token(&path, DATA_TERMS) || path.ends_with(".sql")) {
            has_data = true;
        }
    }

    if has_auth {
        RiskArea::Auth
    } else if has_ci {
        RiskArea::Ci
    } else if has_data {
        RiskArea::Data
    } else {
        RiskArea::None
    }
}

/// Parsed keep/drop/escalate choice from a per-finding answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Choice {
    Keep,
    Drop,
    Escalate,
}

/// Per-finding decision from the generated keep/drop/escalate question.
#[derive(Debug, Clone)]
pub struct FindingDecision {
    /// The model's explicit selection; the authoritative gate signal.
    pub choice: Choice,
}

/// Typed answers parsed from the `result.answers` envelope.
#[derive(Debug, Clone)]
pub struct DecisionAnswers {
    pub needs_human: f64,
    /// One decision per Layer 0 finding, in finding order (gate
    /// keep/drop/escalate routing on the model's explicit choice). Empty when the run
    /// had no findings or the envelope omitted the per-finding answers
    /// (in which case every finding is kept).
    pub finding_decisions: Vec<FindingDecision>,
}

/// Redact one added line. PEM private-key body lines carry no per-line
/// marker, so `in_key` tracks BEGIN/END state across a file's added lines:
/// every line from a `-----BEGIN ... PRIVATE KEY-----` marker through its
/// END marker becomes `[redacted]`; an unterminated block redacts to the
/// end of the file. A line holding both markers (a JSON-embedded key)
/// redacts alone.
fn redact_added_line(line: &str, in_key: &mut bool) -> String {
    let has_marker = |kind: &str| line.contains(kind) && line.contains("PRIVATE KEY-----");
    if *in_key || has_marker("-----BEGIN ") {
        *in_key = !has_marker("-----END ");
        return "[redacted]".to_string();
    }
    crate::rules::secrets::redact_patterns(line)
}

/// Build the minimal request state: diff shape (paths, hunk headers, line
/// counts) plus capped, secret-redacted added lines per file — never raw
/// file contents. Files whose hunks retain no added lines degrade to the
/// metadata-only summary. Truncation from the byte caps is marked with a
/// boolean at the file and diff level.
pub fn build_state(files: &[ChangedFile], findings: &[Finding], risk_area: RiskArea) -> Value {
    let mut total_bytes = 0usize;
    let mut diff_truncated = false;
    let file_summaries: Vec<Value> = files
        .iter()
        .map(|f| {
            let added: usize = f.hunks.iter().map(|h| h.added).sum();
            let removed: usize = f.hunks.iter().map(|h| h.removed).sum();
            // Hunk headers pass through the same redaction as added lines
            // (issue #105): the @@ funcname context is file text and must
            // never carry a secret into the payload.
            let headers: Vec<String> = f
                .hunks
                .iter()
                .map(|h| crate::rules::secrets::redact_patterns(&h.header))
                .collect();
            let mut summary = json!({
                "path": f.path,
                "added": added,
                "removed": removed,
                "hunks": headers,
            });
            // Retained added lines: redacted, then byte-capped (4 KiB per
            // file, 32 KiB total). Redaction runs before any capping or
            // serialization; it is best-effort (Layer 0 patterns plus PEM
            // key blocks), not a privacy boundary: use --no-model for
            // sensitive repos.
            let mut lines: Vec<String> = Vec::new();
            let mut file_bytes = 0usize;
            let mut truncated = false;
            let mut in_key = false;
            for hunk in &f.hunks {
                for line in &hunk.added_lines {
                    let line = redact_added_line(line, &mut in_key);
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
            "risk_area": risk_area.as_str(),
            "wording_version": WORDING_VERSION,
        },
    })
}

/// Build the decision questions per SPEC §8.2: `needs_human` plus one
/// keep/drop/escalate choice question per Layer 0 finding.
///
/// The questions object contains ONLY question specs: the Clef API rejects
/// any extra key with HTTP 422. The wording stamp therefore lives in the
/// state (`context.wording_version`), set by `build_state`.
pub fn build_questions(findings: &[Finding]) -> Value {
    let mut questions = json!({
        "needs_human": {
            "type": "noul",
            "instructions": "Should a human reviewer approve this diff before it merges?",
        },
    });
    // One keep/drop/escalate choice question per Layer 0 finding,
    // instructions quoting the finding so the model judges the actual
    // text. Answers are keyed `finding_<i>` in finding order. Past the
    // API's question cap only `needs_human` is sent; the gate then keeps
    // every finding (answer-count mismatch, SPEC §8.2).
    let per_finding = if findings.len() < MAX_QUESTIONS {
        findings
    } else {
        &[]
    };
    for (i, f) in per_finding.iter().enumerate() {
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

/// The `needs_human` answer: a `noul` probability.
#[derive(Deserialize)]
struct NoulAnswer {
    noul: f64,
}

/// A per-finding answer: the model's explicit choice.
#[derive(Deserialize)]
struct ChoiceAnswer {
    choice: Choice,
}

/// Parse the `result.answers` object into typed answers. Errors on a
/// missing, malformed, or out-of-range (not a finite value in [0, 1])
/// `needs_human` probability. Per-finding answers (`finding_<i>`) are
/// collected in order; a malformed one fails the whole call, so the gate
/// keeps every finding (SPEC §8.4 semantics).
pub fn parse_answers(answers: &Value) -> anyhow::Result<DecisionAnswers> {
    let needs_human = answers
        .get("needs_human")
        .and_then(|a| NoulAnswer::deserialize(a).ok())
        .map(|a| a.noul)
        .filter(|p| (0.0..=1.0).contains(p))
        .ok_or_else(|| {
            anyhow::anyhow!("needs_human answer missing a noul probability in [0, 1]")
        })?;
    let finding_decisions = (0..)
        .map_while(|i| answers.get(format!("finding_{i}")).map(|a| (i, a)))
        .map(|(i, a)| {
            ChoiceAnswer::deserialize(a)
                .map(|a| FindingDecision { choice: a.choice })
                .map_err(|e| anyhow::anyhow!("finding_{i} answer: {e}"))
        })
        .collect::<anyhow::Result<_>>()?;
    Ok(DecisionAnswers {
        needs_human,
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
    fn parses_canned_envelope() {
        let answers: Value = serde_json::from_str(
            r#"{
                "needs_human": {"type": "noul", "noul": 0.88}
            }"#,
        )
        .unwrap();
        let parsed = parse_answers(&answers).unwrap();
        assert!((parsed.needs_human - 0.88).abs() < f64::EPSILON);
        assert!(parsed.finding_decisions.is_empty());
    }

    #[test]
    fn errors_on_missing_or_malformed_needs_human() {
        let empty = json!({});
        assert!(parse_answers(&empty).is_err());
        let bad = json!({"needs_human": {"type": "noul", "noul": "high"}});
        assert!(parse_answers(&bad).is_err());
    }

    #[test]
    fn needs_human_accepts_the_unit_interval_bounds() {
        // Arrange
        let bounds = [0.0, 1.0].map(|p| json!({"needs_human": {"noul": p}}));
        // Act
        let parsed: Vec<f64> = bounds
            .iter()
            .map(|a| parse_answers(a).unwrap().needs_human)
            .collect();
        // Assert
        assert_eq!(parsed, [0.0, 1.0]);
    }

    #[test]
    fn needs_human_outside_unit_interval_fails_the_call() {
        // Arrange: probabilities a model must never return.
        let out_of_range = [-0.1, 1.5, 1e300].map(|p| json!({"needs_human": {"noul": p}}));
        // Act + Assert: rejected, so the failed-call degradation applies.
        for answers in &out_of_range {
            assert!(parse_answers(answers).is_err(), "accepted {answers}");
        }
    }

    #[test]
    fn classify_risk_area_matches_paths_and_lines_in_priority_order() {
        let file = |path: &str, lines: &[&str]| ChangedFile {
            path: path.into(),
            hunks: vec![crate::diff::Hunk {
                header: "@@ -1,1 +1,1 @@".into(),
                added: lines.len(),
                removed: 0,
                added_lines: lines.iter().map(|s| (*s).to_string()).collect(),
            }],
        };

        // Happy paths for each risk area.
        assert_eq!(
            classify_risk_area(&[file("src/stripe_client.rs", &[])]),
            RiskArea::Money
        );
        assert_eq!(
            classify_risk_area(&[file("src/handler.rs", &["let x = refund_order();"])]),
            RiskArea::Money
        );
        assert_eq!(
            classify_risk_area(&[file("src/oauth/login.rs", &[])]),
            RiskArea::Auth
        );
        assert_eq!(
            classify_risk_area(&[file("src/middleware.rs", &["verify_jwt(token)"])]),
            RiskArea::Auth
        );
        assert_eq!(
            classify_risk_area(&[file(".github/workflows/ci.yml", &[])]),
            RiskArea::Ci
        );
        assert_eq!(
            classify_risk_area(&[file("db/migrations/001_init.sql", &[])]),
            RiskArea::Data
        );
        assert_eq!(
            classify_risk_area(&[file("src/lib.rs", &["let x = 1;"])]),
            RiskArea::None
        );

        // Priority order: Money > Auth > Ci > Data.
        assert_eq!(
            classify_risk_area(&[
                file("db/schema.sql", &[]),
                file(".github/workflows/deploy.yml", &[]),
                file("src/auth.rs", &[]),
                file("src/billing.rs", &[]),
            ]),
            RiskArea::Money
        );
        assert_eq!(
            classify_risk_area(&[
                file("db/schema.sql", &[]),
                file(".github/workflows/deploy.yml", &[]),
                file("src/session.rs", &[]),
            ]),
            RiskArea::Auth
        );
        assert_eq!(
            classify_risk_area(&[
                file("db/schema.sql", &[]),
                file(".github/workflows/deploy.yml", &[]),
            ]),
            RiskArea::Ci
        );

        // Edge cases: Data inspects path only (not added lines); empty diff -> None.
        assert_eq!(
            classify_risk_area(&[file("src/lib.rs", &["// database migration sql"])]),
            RiskArea::None
        );
        assert_eq!(classify_risk_area(&[]), RiskArea::None);
    }

    #[test]
    fn classify_risk_area_matches_tokens_and_rejects_substrings() {
        let file = |path: &str, lines: &[&str]| ChangedFile {
            path: path.into(),
            hunks: vec![crate::diff::Hunk {
                header: "@@ -1,1 +1,1 @@".into(),
                added: lines.len(),
                removed: 0,
                added_lines: lines.iter().map(|s| (*s).to_string()).collect(),
            }],
        };

        // Positive token matches across paths and added lines.
        assert_eq!(
            classify_risk_area(&[file("src/pay_service.rs", &[])]),
            RiskArea::Money
        );
        assert_eq!(
            classify_risk_area(&[file("src/lib.rs", &["payout"])]),
            RiskArea::Money
        );
        assert_eq!(
            classify_risk_area(&[file("src/lib.rs", &["refund"])]),
            RiskArea::Money
        );
        assert_eq!(
            classify_risk_area(&[file("src/user_auth.rs", &[])]),
            RiskArea::Auth
        );
        assert_eq!(
            classify_risk_area(&[file("src/lib.rs", &["auth-token"])]),
            RiskArea::Auth
        );
        assert_eq!(
            classify_risk_area(&[file("db/schema.sql", &[])]),
            RiskArea::Data
        );

        // Near-misses must not trigger substring false positives.
        for (path, line) in [
            ("src/payload.rs", "let payload = vec![];"),
            ("src/display.rs", "impl Display for Widget {}"),
            ("src/author.rs", "let author = \"alice\";"),
            (
                "src/authority.rs",
                "let authority = \"https://example.test\";",
            ),
            ("src/weight.rs", "let weight = 10;"),
            ("src/oracle.rs", "let oracle = 1;"),
        ] {
            assert_eq!(
                classify_risk_area(&[file(path, &[line])]),
                RiskArea::None,
                "near-miss {path:?} / {line:?} should classify as None"
            );
        }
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
        let state = build_state(&files, &findings, RiskArea::Money);
        assert_eq!(state["context"]["file_count"], 1);
        assert_eq!(state["context"]["risk_area"], "money");
        assert_eq!(state["context"]["wording_version"], WORDING_VERSION);
        assert_eq!(state["diff"]["files"][0]["path"], "src/a.rs");
        assert_eq!(state["diff"]["files"][0]["added"], 4);
        assert_eq!(state["findings"][0]["rule_id"], "test/rule");
        let questions = build_questions(&findings);
        assert_eq!(questions["needs_human"]["type"], "noul");
        assert!(questions.get("risk_area").is_none());
        assert!(questions.get("impact_severity").is_none());
        assert!(questions.get("blocker_confirm").is_none());
        // One keep/drop/escalate question per finding, quoting it.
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
    fn questions_respect_api_cap_of_64() {
        // Arrange
        let f = Finding {
            rule_id: "test/rule".into(),
            severity: crate::findings::Severity::Warning,
            confidence: crate::findings::Confidence::High,
            file: "src/a.rs".into(),
            line: 1,
            message: "m".into(),
            remediation: "r".into(),
            authority: "https://example.test".into(),
            origin: crate::findings::Origin::Rule,
        };
        // Act
        let at_cap = build_questions(&vec![f.clone(); MAX_QUESTIONS - 1]);
        let over_cap = build_questions(&vec![f; MAX_QUESTIONS]);
        // Assert: 63 findings fill the 64-question request exactly.
        assert_eq!(at_cap.as_object().unwrap().len(), MAX_QUESTIONS);
        // Assert: 64 findings fall back to needs_human only.
        let over = over_cap.as_object().unwrap();
        assert_eq!(over.len(), 1);
        assert!(over.contains_key("needs_human"));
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
        let state = build_state(&files, &[], RiskArea::None);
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
        let state = build_state(&big, &[], RiskArea::None);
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
        let state = build_state(&files, &[], RiskArea::None);
        let entry = &state["diff"]["files"][0];
        assert!(entry.get("added_lines").is_none());
        assert_eq!(entry["removed"], 2);
        assert_eq!(state["diff"]["truncated"], false);
    }
    #[test]
    fn questions_envelope_stamps_wording_version_and_only_emits_kept_questions() {
        let questions = build_questions(&[]);
        let state = build_state(&[], &[], RiskArea::None);
        assert_eq!(state["context"]["wording_version"], WORDING_VERSION);
        assert_eq!(state["context"]["risk_area"], "none");
        assert!(
            questions.get("wording_version").is_none(),
            "extra keys in the questions map are rejected by the API with HTTP 422"
        );
        // Only needs_human is emitted when there are no findings.
        assert_eq!(questions.as_object().unwrap().len(), 1);
        // Predicate-positive needs_human wording: yes = approval required.
        let needs = questions["needs_human"]["instructions"].as_str().unwrap();
        assert_eq!(
            needs,
            "Should a human reviewer approve this diff before it merges?"
        );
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
    fn failed_layer_header_says_failed_and_skip_wording_unchanged() {
        // Issue #105: a failed call is not a skip; the reason stays in the
        // header either way.
        assert_eq!(
            DecisionLayer::Failed("boom".to_string()).header(),
            "decision layer: failed (boom)"
        );
        assert_eq!(
            DecisionLayer::Skipped("no key").header(),
            "decision layer: skipped (no key)"
        );
        assert_eq!(
            DecisionLayer::Skipped("--no-model").header(),
            "decision layer: skipped (--no-model)"
        );
    }

    #[test]
    fn build_state_redacts_hunk_headers_before_the_payload() {
        // Arrange: a hunk header carrying a secret-shaped funcname context
        // (the git @@ line can include unchanged file text).
        let pat = format!("ghp_{}", "A".repeat(36));
        let file = ChangedFile {
            path: "src/a.py".into(),
            hunks: vec![crate::diff::Hunk {
                header: format!("@@ -1 +1 @@ def load({pat})"),
                added: 1,
                removed: 0,
                added_lines: vec!["let x = 1;".to_string()],
            }],
        };
        // Act
        let state = build_state(&[file], &[], RiskArea::None);
        let headers = state["diff"]["files"][0]["hunks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect::<Vec<_>>();
        // Assert: secret redacted, header shape intact.
        assert!(!headers.iter().any(|h| h.contains(&pat)));
        assert!(headers.iter().any(|h| h.contains("[redacted]")));
        assert!(headers[0].starts_with("@@ -1 +1 @@"));
    }

    /// PEM markers and a fake base64 body, built at runtime so no literal
    /// key block lands in source (secret-scan hooks would flag it).
    fn pem_parts() -> (String, String, Vec<String>) {
        let begin = format!("-----BEGIN RSA {}-----", "PRIVATE KEY");
        let end = format!("-----END RSA {}-----", "PRIVATE KEY");
        let body = (0..3)
            .map(|i| format!("MIIC{i}{}", "Qk".repeat(30)))
            .collect();
        (begin, end, body)
    }

    fn hunk(lines: Vec<String>) -> crate::diff::Hunk {
        crate::diff::Hunk {
            header: "@@ -0,0 +1 @@".into(),
            added: lines.len(),
            removed: 0,
            added_lines: lines,
        }
    }

    #[test]
    fn build_state_redacts_every_pem_key_body_line() {
        // Arrange: a terminated key block between two ordinary lines.
        let (begin, end, body) = pem_parts();
        let mut lines = vec!["let a = 1;".to_string(), begin];
        lines.extend(body.iter().cloned());
        lines.extend([end, "let b = 2;".to_string()]);
        let file = ChangedFile {
            path: "keys/id_rsa".into(),
            hunks: vec![hunk(lines)],
        };
        // Act: serialize the full request state, as sent.
        let state = build_state(&[file], &[], RiskArea::None);
        let sent = state.to_string();
        // Assert: no body line leaves; context outside the block survives.
        assert!(body.iter().all(|b| !sent.contains(b.as_str())));
        let kept = &state["diff"]["files"][0]["added_lines"];
        assert_eq!(kept[0], "let a = 1;");
        assert_eq!(kept[6], "let b = 2;");
    }

    #[test]
    fn build_state_redacts_unterminated_pem_block_to_end_of_file_only() {
        // Arrange: BEGIN with no END, body split across two hunks, and a
        // second file that must not inherit the open-block state.
        let (begin, _, body) = pem_parts();
        let key_file = ChangedFile {
            path: "keys/a.pem".into(),
            hunks: vec![hunk(vec![begin, body[0].clone()]), hunk(body[1..].to_vec())],
        };
        let next_file = ChangedFile {
            path: "src/b.rs".into(),
            hunks: vec![hunk(vec!["let c = 3;".to_string()])],
        };
        // Act
        let state = build_state(&[key_file, next_file], &[], RiskArea::None);
        let sent = state.to_string();
        // Assert
        assert!(body.iter().all(|b| !sent.contains(b.as_str())));
        assert_eq!(state["diff"]["files"][1]["added_lines"][0], "let c = 3;");
    }

    #[test]
    fn parses_per_finding_decisions_in_order() {
        let answers: Value = serde_json::from_str(
            r#"{
                "needs_human": {"type": "noul", "noul": 0.0},
                "finding_0": {"type": "choice", "choice": "drop",
                              "probabilities": {"keep": 0.05, "drop": 0.95}},
                "finding_1": {"type": "choice", "choice": "keep", "confidence": 0.9}
            }"#,
        )
        .unwrap();
        let parsed = parse_answers(&answers).unwrap();
        assert_eq!(parsed.finding_decisions.len(), 2);
        assert_eq!(parsed.finding_decisions[0].choice, Choice::Drop);
        assert_eq!(parsed.finding_decisions[1].choice, Choice::Keep);
    }

    #[test]
    fn unknown_finding_choice_fails_the_call() {
        let answers: Value = serde_json::from_str(
            r#"{
                "needs_human": {"type": "noul", "noul": 0.0},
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
                "needs_human": {"type": "noul", "noul": 0.0},
                "finding_0": {"type": "choice"}
            }"#,
        )
        .unwrap();
        assert!(parse_answers(&answers).is_err());
    }
}
