// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Clef 2 HTTP client, answer-envelope parsing, and secret redaction.

use super::Credentials;
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::Duration;

/// Model selector sent in the request body (verified against clef.mjs).
const MODEL_SELECTOR: &str = "clef-2";
/// Cloudflare Workers AI route for the Clef 2 model.
const MODEL_ROUTE: &str = "@cf/cloudflare/clef-2";
/// Hard timeout for the decision call (SPEC §8.4: 10 s).
const TIMEOUT_SECS: u64 = 10;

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
    use crate::decision::DecisionLayer;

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
