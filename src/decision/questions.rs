// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Decision question envelope per SPEC §8.2.

use crate::findings::Finding;
use serde_json::{Value, json};

/// Clef 2 accepts 1 to 64 questions per request (Workers AI model page).
const MAX_QUESTIONS: usize = 64;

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
            "criteria": {
                "true": "the diff can cause harm if it is wrong: money, auth, permissions, secrets, data, or runtime behavior",
                "false": "the diff is routine: docs, formatting, or a version or digest bump",
            },
        },
    });
    // One keep/drop/escalate choice question per Layer 0 finding,
    // instructions quoting the finding so the model judges the actual
    // text. Answers are keyed `finding_<i>` in finding order. Past the
    // API's question cap only `needs_human` is sent (SPEC §8.2).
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
                "keep": "the finding is a real problem worth reporting to the author",
                "drop": "the finding is wrong, inert, or below the severity worth reporting",
                "escalate": "the finding may be exploitable or needs a human to judge",
            },
        });
    }
    questions
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decision::{RiskArea, WORDING_VERSION, build_state};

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
        // The API rejects noul criteria without both descriptions.
        for side in ["true", "false"] {
            assert!(questions["needs_human"]["criteria"][side].is_string());
        }
    }

    #[test]
    fn finding_choice_criteria_are_non_null_one_line_strings() {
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
        let questions = build_questions(&[f]);
        let instructions = questions["finding_0"]["instructions"]
            .as_str()
            .unwrap()
            .to_string();
        // Assert: each choice option carries a one-line description.
        for option in ["keep", "drop", "escalate"] {
            let c = questions["finding_0"]["criteria"][option].as_str().unwrap();
            assert!(!c.is_empty());
            assert!(!c.contains('\n'), "criteria must be one line");
        }
        // Assert: instructions are byte-identical regardless of criteria.
        let again = build_questions(&[Finding {
            rule_id: "test/rule".into(),
            severity: crate::findings::Severity::Warning,
            confidence: crate::findings::Confidence::High,
            file: "src/a.rs".into(),
            line: 1,
            message: "m".into(),
            remediation: "r".into(),
            authority: "https://example.test".into(),
            origin: crate::findings::Origin::Rule,
        }]);
        assert_eq!(
            again["finding_0"]["instructions"].as_str(),
            Some(instructions.as_str())
        );
    }

    #[test]
    fn state_wording_stamp_equals_wording_version() {
        // Arrange
        let state = build_state(&[], &[], RiskArea::None);
        // Assert: the state stamp matches the crate constant.
        assert_eq!(state["context"]["wording_version"], WORDING_VERSION);
        assert_eq!(WORDING_VERSION, 4);
    }
}
