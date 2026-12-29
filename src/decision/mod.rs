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

mod classify;
mod client;
mod questions;
mod state;

pub use classify::{DecisionLayer, RiskArea, classify_risk_area};
pub use client::{Choice, DecisionAnswers, FindingDecision, call, parse_answers};
pub use questions::build_questions;
pub use state::build_state;

/// Version stamp for the question wording (SPEC §8.2). Bumped whenever the
/// instruction or criteria text in `build_questions` changes; eval envelopes recorded
/// against a wording version are replayed only against the same version.
pub const WORDING_VERSION: u32 = 4;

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_require_both_env_vars() {
        assert!(credentials_from(None, Some("acct".into())).is_none());
        assert!(credentials_from(Some("tok".into()), None).is_none());
        assert!(credentials_from(Some(String::new()), Some("acct".into())).is_none());
        let c = credentials_from(Some("tok".into()), Some("acct".into()));
        assert!(c.is_some());
    }
}
