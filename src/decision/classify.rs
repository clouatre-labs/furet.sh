// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Decision-layer outcome type and deterministic risk-area classification.

use super::DecisionAnswers;
use crate::diff::ChangedFile;
use serde::Serialize;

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_risk_area_matches_paths_and_lines_in_priority_order() {
        let file = |path: &str, lines: &[&str]| ChangedFile {
            path: path.into(),
            hunks: vec![crate::diff::Hunk {
                header: "@@ -1,1 +1,1 @@".into(),
                added: lines.len(),
                removed: 0,
                added_lines: lines.iter().map(|s| (*s).to_string()).collect(),
                removed_lines: Vec::new(),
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
                removed_lines: Vec::new(),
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
}
