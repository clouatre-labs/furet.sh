// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! GitHub Actions workflow rules: token permissions, untrusted checkout,
//! and cron schedules that cannot fire as intended.

use super::{Rule, RuleMeta};
use crate::findings::{Confidence, Finding, Origin, Severity};
use regex::Regex;
use std::sync::LazyLock;

/// Whether `path` is a GitHub Actions workflow file.
fn is_workflow(path: &str) -> bool {
    let p = path.replace('\\', "/");
    p.starts_with(".github/workflows/") && (p.ends_with(".yml") || p.ends_with(".yaml"))
}

/// One finding per rule, sharing construction.
fn finding(meta: &RuleMeta, path: &str, line: u32, message: String) -> Finding {
    Finding {
        rule_id: meta.id.to_string(),
        severity: meta.severity,
        confidence: meta.confidence,
        file: path.to_string(),
        line,
        message,
        remediation: "see the linked authority for the recommended fix".to_string(),
        authority: meta.authority.to_string(),
        origin: Origin::Rule,
    }
}

/// Flag `gh pr` / `gh api` usage without a least-privilege permissions block.
pub struct MissingPermission;

static GH_WRITE_USAGE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?im)^\s*(?:-\s*)?run:.*\bgh (pr|api)\b").expect("valid regex"));

static PERMISSIONS_BLOCK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?im)^\s*permissions:").expect("valid regex"));

static GRANTED_SCOPE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?im)^\s+(pull-requests|contents)\s*:\s*(write|all)|^\s*permissions:\s*(write-all|read-all)").expect("valid regex")
});

impl Rule for MissingPermission {
    fn meta(&self) -> &RuleMeta {
        static META: RuleMeta = RuleMeta {
            id: "wf/missing-permission",
            severity: Severity::Issue,
            confidence: Confidence::Certain,
            description: "Workflow uses gh pr/gh api without a least-privilege permissions block",
            authority: "https://docs.github.com/actions/security-for-github-actions/security-guides/automatic-token-authentication",
        };
        &META
    }

    fn applies(&self, path: &str) -> bool {
        is_workflow(path)
    }

    fn check(&self, path: &str, content: &str) -> Vec<Finding> {
        let Some(usage) = GH_WRITE_USAGE.find(content) else {
            return Vec::new();
        };
        // KISS heuristic: a permissions block granting pull-requests or
        // contents write (or write-all) satisfies the least-privilege need.
        if PERMISSIONS_BLOCK.is_match(content) && GRANTED_SCOPE.is_match(content) {
            return Vec::new();
        }
        let line = content[..usage.start()].lines().count() as u32 + 1;
        vec![finding(
            self.meta(),
            path,
            line,
            "workflow runs `gh` commands implying write scopes but declares no permissions block granting them; the GITHUB_TOKEN falls back to the default (often too broad) policy".to_string(),
        )]
    }
}

/// Flag `pull_request_target` jobs that check out and execute PR-head code.
pub struct PullRequestTarget;

static PR_TARGET_TRIGGER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^\s*pull_request_target\s*:").expect("valid regex"));

static UNTRUSTED_CHECKOUT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"refs/pull/.*/head|github\.event\.pull_request\.head\.sha").expect("valid regex")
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
        };
        &META
    }

    fn applies(&self, path: &str) -> bool {
        is_workflow(path)
    }

    fn check(&self, path: &str, content: &str) -> Vec<Finding> {
        if !PR_TARGET_TRIGGER.is_match(content) {
            return Vec::new();
        }
        let Some(checkout) = UNTRUSTED_CHECKOUT.find(content) else {
            return Vec::new();
        };
        if !RUN_STEP.is_match(content) {
            return Vec::new();
        }
        let line = content[..checkout.start()].lines().count() as u32 + 1;
        vec![finding(
            self.meta(),
            path,
            line,
            "workflow triggers on pull_request_target and checks out PR-head code (refs/pull/*/head or head.sha) while running build/test steps in the same untrusted context; a fork can execute arbitrary code with privileged secrets".to_string(),
        )]
    }
}

/// Flag cron schedules that can never fire as intended.
pub struct CronWindow;

static CRON_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?im)^\s*(?:-\s*)?cron:\s*['\"]?([^'\"\n]+)['\"]?"#).expect("valid regex")
});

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
        };
        &META
    }

    fn applies(&self, path: &str) -> bool {
        is_workflow(path)
    }

    fn check(&self, path: &str, content: &str) -> Vec<Finding> {
        let mut findings = Vec::new();
        for cap in CRON_LINE.captures_iter(content) {
            let whole = cap.get(0).expect("match 0 exists");
            let expr = cap.get(1).expect("group 1 exists").as_str().trim();
            let line = content[..whole.start()].lines().count() as u32 + 1;
            let fields: Vec<&str> = expr.split_whitespace().collect();
            let message = if fields.len() != 5 {
                Some(format!(
                    "cron `{expr}` has {} fields; GitHub Actions expects exactly 5 (minute hour day-of-month month day-of-week), so this schedule never fires as intended",
                    fields.len()
                ))
            } else if field_is_restricted(fields[2]) && field_is_restricted(fields[4]) {
                Some(format!(
                    "cron `{expr}` restricts both day-of-month and day-of-week; cron AND semantics make it fire only when both match (e.g. once every few years), which is almost never intended"
                ))
            } else {
                None
            };
            if let Some(msg) = message {
                findings.push(finding(self.meta(), path, line, msg));
            }
        }
        findings
    }
}
