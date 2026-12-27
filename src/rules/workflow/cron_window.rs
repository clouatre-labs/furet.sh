// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Flag cron schedules that can never fire as intended.

use super::{is_workflow, line_at};
use crate::findings::{Confidence, Finding, Severity};
use crate::policy::Policy;
use crate::rules::{Rule, RuleMeta};
use regex::Regex;
use std::sync::LazyLock;

pub struct CronWindow;

static CRON_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?im)^[ \t]*(?:-\s*)?cron:\s*(['\"]?)([^'\"\n]+)['\"]?"#).expect("valid regex")
});

/// Where YAML ends a plain scalar: `#` at its start or after whitespace.
static YAML_COMMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:^|\s)#").expect("valid regex"));

fn field_is_restricted(field: &str) -> bool {
    !field.contains('*')
}

impl Rule for CronWindow {
    fn meta(&self) -> &RuleMeta {
        static META: RuleMeta = RuleMeta {
            id: "wf/cron-window",
            severity: Severity::Warning,
            confidence: Confidence::Medium,
            description: "Scheduled cron expression can never fire as intended",
            authority: "https://crontab.guru/#0_0_1_*_1",
            remediation: "see the linked authority for the recommended fix",
        };
        &META
    }

    fn applies(&self, path: &str) -> bool {
        is_workflow(path)
    }

    fn check(&self, path: &str, content: &str, _policy: &Policy) -> Vec<Finding> {
        let mut findings = Vec::new();
        for cap in CRON_LINE.captures_iter(content) {
            let whole = cap.get(0).expect("match 0 exists");
            // A quoted value ends at its closing quote, so a `#` inside it is
            // cron text; an unquoted value ends at a comment (issue #292).
            let value = &cap[2];
            let expr = match YAML_COMMENT.find(value) {
                Some(comment) if cap[1].is_empty() => &value[..comment.start()],
                _ => value,
            }
            .trim();
            let line = line_at(content, whole.start());
            let fields: Vec<&str> = expr.split_whitespace().collect();
            let message = if fields.len() != 5 {
                Some(format!(
                    "cron `{expr}` has {} fields; GitHub Actions expects exactly 5 (minute hour day-of-month month day-of-week), so this schedule never fires as intended",
                    fields.len()
                ))
            } else if field_is_restricted(fields[2]) && field_is_restricted(fields[4]) {
                Some(format!(
                    "cron `{expr}` restricts both day-of-month and day-of-week; when both fields are restricted cron uses OR semantics, firing when either matches (e.g. every 1st of the month plus every Monday), which is rarely intended"
                ))
            } else {
                None
            };
            if let Some(msg) = message {
                findings.push(self.meta().finding(path, line, msg));
            }
        }
        findings
    }
}

#[cfg(test)]
mod cron_tests {
    use super::*;

    #[test]
    fn cron_message_states_or_semantics_for_both_restricted_days() {
        // Arrange: schedule restricting both day-of-month and day-of-week.
        let rule = CronWindow;
        let content = "on:\n  schedule:\n    - cron: '0 0 1 * 1'\n";
        // Act
        let findings = rule.check("positive.yml", content, &Policy::default());
        // Assert: message describes crontab(5) OR semantics, not AND.
        assert_eq!(findings.len(), 1);
        let msg = &findings[0].message;
        assert!(msg.contains("OR semantics"), "message: {msg}");
        assert!(msg.contains("either matches"), "message: {msg}");
        assert!(!msg.contains("AND semantics"), "message: {msg}");
    }
}

#[cfg(test)]
mod comment_tests {
    use super::*;

    #[test]
    fn message_leaves_out_the_comment_after_an_unquoted_cron() {
        // Arrange: four fields, then a comment that would make it six.
        let content = "on:\n  schedule:\n    - cron: 0 5 * * # weekly\n";
        // Act
        let findings = CronWindow.check("w.yml", content, &Policy::default());
        // Assert
        assert_eq!(findings.len(), 1);
        let msg = &findings[0].message;
        assert!(msg.contains("`0 5 * *` has 4 fields"), "message: {msg}");
    }
}

#[cfg(test)]
mod line_tests {
    use super::*;

    #[test]
    fn cron_after_blank_line_reports_the_cron_line() {
        // Arrange: a blank line precedes the cron entry on line 4.
        let rule = CronWindow;
        let content = "on:\n  schedule:\n\n    - cron: '0 0 1 * 1'\n";
        // Act
        let findings = rule.check(".github/workflows/w.yml", content, &Policy::default());
        // Assert: the cron line, not the blank line above it.
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, 4);
    }
}
