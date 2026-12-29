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
    /// The model's explicit selection.
    pub choice: Choice,
    /// Signed margin `p(choice) - p(runner-up)` when probabilities were
    /// recorded; `None` when absent, non-numeric, or incomplete.
    pub margin: Option<f64>,
}

/// Typed answers parsed from the `result.answers` envelope.
#[derive(Debug, Clone)]
pub struct DecisionAnswers {
    pub needs_human: f64,
    /// Raw input token count from the successful call's usage block
    /// (`result.usage.input_tokens`); `None` when the provider omitted it
    /// or it was not an integer. Never fails the call.
    pub input_tokens: Option<u64>,
    /// One decision per Layer 0 finding, in finding order. Empty when the
    /// envelope omitted the per-finding answers.
    pub finding_decisions: Vec<FindingDecision>,
}

/// The `needs_human` answer: a `noul` probability.
#[derive(Deserialize)]
struct NoulAnswer {
    noul: f64,
}

/// A per-finding answer: the model's explicit choice plus optional
/// per-option probabilities (kept raw so invalid entries can be ignored).
#[derive(Deserialize)]
struct ChoiceAnswer {
    choice: Choice,
    #[serde(default)]
    probabilities: Option<serde_json::Map<String, Value>>,
}

/// Compute the signed margin `p(choice) - p(runner-up)` from recorded
/// probabilities. Tolerant: non-numeric, NaN, or out-of-range entries are
/// ignored, and a missing chosen or runner-up option yields `None`; an
/// exact tie resolves to `Some(0.0)`.
fn margin(choice: Choice, probabilities: Option<&serde_json::Map<String, Value>>) -> Option<f64> {
    let probabilities = probabilities?;
    let mut chosen: Option<f64> = None;
    let mut runner_up: Option<f64> = None;
    for (key, p) in probabilities {
        let Some(p) = p
            .as_f64()
            .filter(|p| p.is_finite() && (0.0..=1.0).contains(p))
        else {
            continue;
        };
        if key == choice_key(choice) {
            chosen = Some(p);
        } else {
            runner_up = Some(runner_up.map_or(p, |r| r.max(p)));
        }
    }
    Some(chosen? - runner_up?)
}

/// The probabilities key for a choice (serde matches lowercase names).
fn choice_key(choice: Choice) -> &'static str {
    match choice {
        Choice::Keep => "keep",
        Choice::Drop => "drop",
        Choice::Escalate => "escalate",
    }
}

/// Parse the `result.answers` object into typed answers. Errors on a
/// missing, malformed, or out-of-range (not a finite value in [0, 1])
/// `needs_human` probability. Per-finding answers (`finding_<i>`) are
/// collected in order; a malformed one fails the whole call
/// (SPEC §8.4).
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
                .map(|a| FindingDecision {
                    choice: a.choice,
                    margin: margin(a.choice, a.probabilities.as_ref()),
                })
                .map_err(|e| anyhow::anyhow!("finding_{i} answer: {e}"))
        })
        .collect::<anyhow::Result<_>>()?;
    Ok(DecisionAnswers {
        needs_human,
        input_tokens: None,
        finding_decisions,
    })
}

/// Surface `errors[].message` strings when the Clef envelope reports a
/// failure; `None` falls back to the generic text.
fn envelope_failure_reason(payload: &Value) -> Option<String> {
    if payload.get("success").and_then(Value::as_bool) == Some(true) {
        return None;
    }
    let messages = payload
        .get("errors")
        .and_then(Value::as_array)
        .map(|errs| {
            errs.iter()
                .filter_map(|e| e.get("message").and_then(Value::as_str))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    (!messages.is_empty()).then(|| messages.join("; "))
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
    call_at("https://api.cloudflare.com", creds, state, questions)
}

/// [`call`] against the API served at `base`.
fn call_at(
    base: &str,
    creds: &Credentials,
    state: &Value,
    questions: &Value,
) -> Result<DecisionAnswers, String> {
    let run = || -> anyhow::Result<DecisionAnswers> {
        let url = format!(
            "{base}/client/v4/accounts/{}/ai/run/{MODEL_ROUTE}",
            creds.account_id
        );
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(TIMEOUT_SECS)))
            .http_status_as_error(false)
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
            .send_json(body)?;
        let status = response.status();
        let payload = response.body_mut().read_json::<Value>();
        // Before `?`: an HTTP error with an unreadable body reports its status.
        if status.is_client_error() || status.is_server_error() {
            let code = status.as_u16();
            match payload.ok().as_ref().and_then(envelope_failure_reason) {
                Some(reason) => anyhow::bail!("{reason} (HTTP {code})"),
                None => anyhow::bail!("http status: {code}"),
            }
        }
        let payload = payload?;
        if let Some(reason) = envelope_failure_reason(&payload) {
            anyhow::bail!(reason);
        } else if payload.get("success").and_then(Value::as_bool) != Some(true) {
            anyhow::bail!("cloudflare returned an unexpected response envelope");
        }
        let answers = payload
            .get("result")
            .and_then(|r| r.get("answers"))
            .ok_or_else(|| anyhow::anyhow!("response missing result.answers"))?;
        let mut parsed = parse_answers(answers)?;
        parsed.input_tokens = usage_input_tokens(&payload);
        Ok(parsed)
    };
    // The one exit for error text, so every message is redacted.
    run().map_err(|e| redact(&e.to_string(), creds))
}

/// Extract `result.usage.input_tokens` from a response envelope. Absence
/// or a non-integer value yields `None`; extraction never fails the call.
fn usage_input_tokens(payload: &Value) -> Option<u64> {
    payload
        .get("result")?
        .get("usage")?
        .get("input_tokens")
        .and_then(Value::as_u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decision::DecisionLayer;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;

    /// Read one whole request, then send `reply`.
    fn answer_once(listener: &TcpListener, reply: &str) {
        let mut reader = BufReader::new(listener.accept().unwrap().0);
        let (mut line, mut length) = (String::new(), 0);
        while reader.read_line(&mut line).unwrap() > 0 && line != "\r\n" {
            if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                length = value.trim().parse().unwrap();
            }
            line.clear();
        }
        reader.read_exact(&mut vec![0; length]).unwrap();
        reader.get_mut().write_all(reply.as_bytes()).unwrap();
    }

    /// Run `call_at` against a local server giving one canned response.
    fn call_canned(status: &str, body: &str) -> Result<DecisionAnswers, String> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let reply = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        std::thread::spawn(move || answer_once(&listener, &reply));
        let creds = Credentials {
            token: "s3cret".into(),
            account_id: "acct123".into(),
        };
        call_at(&base, &creds, &json!({}), &json!({}))
    }

    #[test]
    fn http_error_with_message_shows_redacted_message_and_status() {
        // Arrange
        let body = r#"{"success": false, "errors": [{"message": "bad s3cret for acct123"}]}"#;
        let statuses = ["422 Unprocessable Entity", "401 Unauthorized"];
        // Act
        let got = statuses.map(|status| call_canned(status, body).unwrap_err());
        // Assert
        assert_eq!(
            got,
            [
                "bad [redacted] for [redacted] (HTTP 422)",
                "bad [redacted] for [redacted] (HTTP 401)",
            ]
        );
    }

    #[test]
    fn http_error_with_non_json_body_shows_status() {
        // Arrange
        let body = "<html>Bad Gateway</html>";
        // Act
        let got = call_canned("502 Bad Gateway", body).unwrap_err();
        // Assert
        assert_eq!(got, "http status: 502");
    }

    #[test]
    fn success_status_with_non_json_body_shows_read_error() {
        // Arrange
        let body = "<html>OK</html>";
        // Act
        let got = call_canned("200 OK", body).unwrap_err();
        // Assert
        assert!(got.starts_with("json: "), "{got}");
        assert!(!got.contains("http status"), "{got}");
    }

    #[test]
    fn success_response_parses_answers() {
        // Arrange
        let body = r#"{"success": true, "result": {"answers": {"needs_human": {"noul": 0.25}}}}"#;
        // Act
        let got = call_canned("200 OK", body).unwrap();
        // Assert
        assert!((got.needs_human - 0.25).abs() < f64::EPSILON);
    }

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
        assert_eq!(parsed.input_tokens, None);
    }

    #[test]
    fn usage_extraction_returns_input_tokens_when_present() {
        // Arrange
        let payload: Value = serde_json::from_str(
            r#"{
                "success": true,
                "result": {
                    "usage": {"input_tokens": 123}
                }
            }"#,
        )
        .unwrap();
        // Act
        let tokens = usage_input_tokens(&payload);
        // Assert
        assert_eq!(tokens, Some(123));
    }

    #[test]
    fn usage_extraction_yields_none_on_missing_or_non_integer_input_tokens() {
        // Arrange
        let missing: Value = serde_json::from_str(r#"{"success": true}"#).unwrap();
        let no_tokens: Value = serde_json::from_str(r#"{"result": {}}"#).unwrap();
        let not_integer: Value =
            serde_json::from_str(r#"{"result": {"usage": {"input_tokens": "many"}}}"#).unwrap();
        // Act
        let got: [Option<u64>; 3] = [
            usage_input_tokens(&missing),
            usage_input_tokens(&no_tokens),
            usage_input_tokens(&not_integer),
        ];
        // Assert
        assert_eq!(got, [None, None, None]);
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
    fn envelope_failure_reason_surfaces_error_messages() {
        // Happy path: single message.
        let payload: Value = serde_json::from_str(
            r#"{"success": false, "errors": [{"code": 10000, "message": "Authentication error"}]}"#,
        )
        .unwrap();
        assert_eq!(
            envelope_failure_reason(&payload).as_deref(),
            Some("Authentication error")
        );
        // Multiple messages join with '; '.
        let multi: Value = serde_json::from_str(
            r#"{"success": false, "errors": [{"message": "a"}, {"message": "b"}]}"#,
        )
        .unwrap();
        assert_eq!(envelope_failure_reason(&multi).as_deref(), Some("a; b"));
    }

    #[test]
    fn envelope_failure_reason_falls_back_when_no_messages() {
        // Missing, empty, and non-string messages all yield None so the
        // caller falls back to the generic text.
        assert_eq!(envelope_failure_reason(&json!({"success": false})), None);
        assert_eq!(
            envelope_failure_reason(&json!({"success": false, "errors": []})),
            None
        );
        assert_eq!(
            envelope_failure_reason(
                &json!({"success": false, "errors": [{"code": 1}, {"message": 42}]})
            ),
            None
        );
    }

    #[test]
    fn failed_envelope_error_message_is_redacted() {
        // A token embedded in an errors[].message never surfaces.
        let creds = Credentials {
            token: "s3cret".into(),
            account_id: "acct123".into(),
        };
        let payload = json!({
            "success": false,
            "errors": [{"message": "bad key s3cret provided"}]
        });
        let reason = envelope_failure_reason(&payload).unwrap();
        let out = redact(&reason, &creds);
        assert!(!out.contains("s3cret"));
        assert_eq!(out, "bad key [redacted] provided");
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
        // Act & Assert (float: compare within 1e-9).
        let m = parsed.finding_decisions[0].margin.unwrap();
        assert!((m - 0.9).abs() < 1e-9);
        assert_eq!(parsed.finding_decisions[1].choice, Choice::Keep);
        // Probabilities absent: margin is None, and the non-margin
        // `confidence` field is tolerated.
        assert_eq!(parsed.finding_decisions[1].margin, None);
    }

    #[test]
    fn margin_is_none_when_probabilities_are_non_numeric() {
        let answers: Value = serde_json::from_str(
            r#"{
                "needs_human": {"type": "noul", "noul": 0.0},
                "finding_0": {"type": "choice", "choice": "drop",
                              "probabilities": {"keep": "high", "drop": 0.95}}
            }"#,
        )
        .unwrap();
        let parsed = parse_answers(&answers).unwrap();
        assert_eq!(parsed.finding_decisions[0].margin, None);
    }

    #[test]
    fn exact_tie_resolves_to_zero_margin() {
        let answers: Value = serde_json::from_str(
            r#"{
                "needs_human": {"type": "noul", "noul": 0.0},
                "finding_0": {"type": "choice", "choice": "keep",
                              "probabilities": {"keep": 0.5, "drop": 0.5}}
            }"#,
        )
        .unwrap();
        let parsed = parse_answers(&answers).unwrap();
        assert_eq!(parsed.finding_decisions[0].margin, Some(0.0));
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
