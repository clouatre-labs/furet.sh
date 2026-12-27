// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Flag `pull_request_target` jobs that check out and execute PR-head code.

use super::{is_workflow, line_at};
use crate::findings::{Confidence, Finding, Severity};
use crate::policy::Policy;
use crate::rules::{Rule, RuleMeta};
use regex::Regex;
use std::sync::LazyLock;

pub struct PullRequestTarget;

static PR_TARGET_TRIGGER: LazyLock<Regex> = LazyLock::new(|| {
    // Block form (`pull_request_target:` key) or inline form (`on:
    // pull_request_target`, issue #114). The `\b` keeps the near-miss
    // `pull_request_targeted:` from matching; commented lines never match
    // because `#` breaks the leading whitespace prefix (issue #110).
    Regex::new(r"(?im)^[ \t]*pull_request_target[ \t]*:|^[ \t]*on:[ \t]+pull_request_target\b")
        .expect("valid regex")
});

static UNTRUSTED_CHECKOUT: LazyLock<Regex> = LazyLock::new(|| {
    // Untrusted-code checkout shapes: the refs/pull/*/head ref, the PR-head
    // SHA, the PR-head branch ref, the PR-head fork repository, or the `gh
    // pr checkout` CLI form (issue #114). The comment guard in check()
    // covers every alternative: it inspects the whole line prefix before
    // the match, independent of which alternative fired.
    Regex::new(
        r"refs/pull/.*/head|github\.event\.pull_request\.head\.sha|github\.event\.pull_request\.head\.ref|github\.event\.pull_request\.head\.repo\.full_name|\bgh\s+pr\s+checkout\b",
    )
    .expect("valid regex")
});

static RUN_STEP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?im)^\s*(-\s*)?run\s*:").expect("valid regex"));

impl Rule for PullRequestTarget {
    fn meta(&self) -> &RuleMeta {
        static META: RuleMeta = RuleMeta {
            id: "wf/pull-request-target",
            severity: Severity::Issue,
            confidence: Confidence::High,
            description: "pull_request_target job checks out and executes PR-head code",
            authority: "https://securitylab.github.com/research/github-actions-preventing-pwn-requests/",
            remediation: "see the linked authority for the recommended fix",
        };
        &META
    }

    fn applies(&self, path: &str) -> bool {
        is_workflow(path)
    }

    fn whole_file(&self) -> bool {
        // File-level rule (issue #105): the finding anchors at the
        // untrusted checkout line, which a trigger-only change leaves
        // untouched. Evidence is aggregated over the whole file, so the
        // rule must not be narrowed to added lines.
        true
    }

    fn check(&self, path: &str, content: &str, _policy: &Policy) -> Vec<Finding> {
        if !PR_TARGET_TRIGGER.is_match(content) {
            return Vec::new();
        }
        // A match on a commented-out line (issue #110) is not evidence, and
        // must not hide a real checkout below it (issue #285): take the
        // first match with real code before it on its line. A trailing
        // comment after a real checkout call still fires.
        let Some(checkout) = UNTRUSTED_CHECKOUT.find_iter(content).find(|m| {
            let line_start = content[..m.start()].rfind('\n').map_or(0, |i| i + 1);
            !content[line_start..m.start()].trim_start().starts_with('#')
        }) else {
            return Vec::new();
        };
        if !RUN_STEP.is_match(content) {
            return Vec::new();
        }
        let line = line_at(content, checkout.start());
        vec![self.meta().finding(path,
            line,
            "workflow triggers on pull_request_target and checks out PR-head code (refs/pull/*/head or head.sha) while running build/test steps in the same untrusted context; a fork can execute arbitrary code with privileged secrets".to_string(),
        )]
    }
}

#[cfg(test)]
mod line_tests {
    use super::*;

    #[test]
    fn mid_line_match_reports_its_own_line() {
        // Arrange: the untrusted checkout ref starts mid-line on line 8.
        let rule = PullRequestTarget;
        let content = "on:\n  pull_request_target:\njobs:\n  build:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: refs/pull/1/head\n      - run: make test\n";
        // Act
        let findings = rule.check(".github/workflows/w.yml", content, &Policy::default());
        // Assert: line 8, not the line after.
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, 8);
    }

    #[test]
    fn checkout_after_a_commented_ref_reports_the_checkout_line() {
        // Arrange: a full-line comment names a ref above a checkout whose
        // own line holds a ` #` inside escaped quotes.
        let rule = PullRequestTarget;
        let content = "on:\n  pull_request_target:\njobs:\n  build:\n    steps:\n      # not refs/pull/1/head\n      - run: \"echo \\\"Testing PR #1\\\" && gh pr checkout 1\"\n";
        // Act
        let findings = rule.check(".github/workflows/w.yml", content, &Policy::default());
        // Assert: the checkout on line 7, not the comment.
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, 7);
    }
}
