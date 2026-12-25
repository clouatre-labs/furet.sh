// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! GitHub Actions workflow rules: token permissions, untrusted checkout,
//! and cron schedules that cannot fire as intended.

use super::{Rule, RuleMeta};
use crate::diff::ChangedFile;
use crate::findings::{Confidence, Finding, Severity};
use crate::policy::Policy;
use regex::Regex;
use std::sync::LazyLock;

/// Whether `path` is a GitHub Actions workflow file.
fn is_workflow(path: &str) -> bool {
    let p = path.replace('\\', "/");
    p.starts_with(".github/workflows/") && (p.ends_with(".yml") || p.ends_with(".yaml"))
}

/// 1-based line number of the line containing `offset` (issue #186).
fn line_at(content: &str, offset: usize) -> u32 {
    content[..offset].matches('\n').count() as u32 + 1
}

/// Flag `gh pr` / `gh api` usage without a least-privilege permissions block.
pub struct MissingPermission;

static GH_WRITE_USAGE: LazyLock<Regex> = LazyLock::new(|| {
    // Two shapes: `gh` on the same line as `run:` (single-line step), or a
    // bare indented `gh` line (multiline `run: |` block, issue #114). A
    // full-line comment can never match: `#` or `- #` breaks the leading
    // whitespace/`-` prefix (issue #110 guard semantics).
    Regex::new(r"(?im)^[ \t]*(?:-[ \t]*)?run:.*\bgh (pr|api)\b|^[ \t]+(?:-[ \t]*)?gh (pr|api)\b")
        .expect("valid regex")
});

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
            remediation: "see the linked authority for the recommended fix",
        };
        &META
    }

    fn applies(&self, path: &str) -> bool {
        is_workflow(path)
    }

    fn whole_file(&self) -> bool {
        // File-level rule (issue #105): the finding anchors at the `gh`
        // usage line, which a trigger-only or unrelated edit may leave
        // untouched. Evidence is aggregated over the whole file, so the
        // rule must not be narrowed to added lines.
        true
    }

    fn check(&self, path: &str, content: &str, _policy: &Policy) -> Vec<Finding> {
        let Some(usage) = GH_WRITE_USAGE.find(content) else {
            return Vec::new();
        };
        // KISS heuristic: a permissions block granting pull-requests or
        // contents write (or write-all) satisfies the least-privilege need.
        if PERMISSIONS_BLOCK.is_match(content) && GRANTED_SCOPE.is_match(content) {
            return Vec::new();
        }
        let line = line_at(content, usage.start());
        vec![self.meta().finding(path,
            line,
            "workflow runs `gh` commands implying write scopes but declares no permissions block granting them; the GITHUB_TOKEN falls back to the default (often too broad) policy".to_string(),
        )]
    }
}

/// Flag `pull_request_target` jobs that check out and execute PR-head code.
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
        let Some(checkout) = UNTRUSTED_CHECKOUT.find(content) else {
            return Vec::new();
        };
        // A match on a commented-out line (issue #110) is not evidence:
        // only fire when real code precedes the match on its line. A
        // trailing comment after a real checkout call still fires.
        let line_start = content[..checkout.start()].rfind('\n').map_or(0, |i| i + 1);
        let is_commented = content[line_start..checkout.start()]
            .trim_start()
            .starts_with('#');
        if is_commented {
            return Vec::new();
        }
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

/// Flag cron schedules that can never fire as intended.
pub struct CronWindow;

static CRON_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?im)^[ \t]*(?:-\s*)?cron:\s*['\"]?([^'\"\n]+)['\"]?"#).expect("valid regex")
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
            let expr = cap.get(1).expect("group 1 exists").as_str().trim();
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

/// Flag workflow `environment:` usage of names absent from the protected
/// environments inventory (`[environments]` in `furet.toml`, audit blocker 4).
pub struct EnvMismatch;

static ENV_INLINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?im)^[ \t]*environment:[ \t]+([A-Za-z0-9_.-]+)[ \t]*$").expect("valid regex")
});

static ENV_BLOCK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?im)^[ \t]*environment:[ \t]*\n[ \t]+name:[ \t]+([A-Za-z0-9_.-]+)")
        .expect("valid regex")
});

impl Rule for EnvMismatch {
    fn meta(&self) -> &RuleMeta {
        static META: RuleMeta = RuleMeta {
            id: "wf/env-mismatch",
            severity: Severity::Issue,
            confidence: Confidence::Certain,
            description: "Workflow uses an environment that is not declared in the [environments] table of furet.toml",
            authority: "https://docs.github.com/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments",
            remediation: "see the linked authority for the recommended fix",
        };
        &META
    }

    fn applies(&self, path: &str) -> bool {
        is_workflow(path)
    }

    fn check(&self, path: &str, content: &str, policy: &Policy) -> Vec<Finding> {
        // Missing or empty inventory is a no-op, never an error.
        if policy.protected_environments.is_empty() {
            return Vec::new();
        }
        let mut findings = Vec::new();
        let mut used = Vec::new();
        for re in [&ENV_INLINE, &ENV_BLOCK] {
            for cap in re.captures_iter(content) {
                let whole = cap.get(0).expect("match 0 exists");
                let name = cap.get(1).expect("group 1 exists").as_str().trim();
                let line = line_at(content, whole.start());
                used.push((name.to_string(), line));
            }
        }
        for (name, line) in used {
            if !policy.protected_environments.iter().any(|p| p == &name) {
                let msg = format!(
                    "environment `{name}` is not declared in the [environments] table of furet.toml; add it to the protected inventory or use a declared environment"
                );
                findings.push(self.meta().finding(path, line, msg));
            }
        }
        findings
    }
}

/// Flag diffs that remove a workflow permissions block or a granted
/// scope (`permissions:` key, `pull-requests/contents: write`, write-all)
/// when the post-image no longer carries that evidence (churn guard).
///
/// Deliberately co-fires with `wf/missing-permission`: a diff that strips
/// permissions while retaining privileged `gh` usage violates both rules,
/// and each reports its own facet (removal evidence vs. retained usage).
/// Accepting the co-fire via `furet-suppress.toml` is the escape hatch.
/// Pure file deletions produce no `ChangedFile` and stay out of scope.
pub struct RemovedPermissions;

/// `start` of the `-start,count` (count defaults to 1) side of an `@@` header.
fn hunk_removed_start(header: &str) -> Option<u32> {
    let spec = header
        .split_whitespace()
        .find(|t| t.starts_with('-') && t.len() > 1)?;
    let spec = spec.strip_prefix('-')?;
    let start = spec.split_once(',').map_or(spec, |(s, _)| s);
    start.parse().ok()
}

/// Whether a removed line is removal evidence. The issue #110 comment
/// guard is re-applied explicitly: a full-line `#` comment is never
/// evidence, and the regexes' leading-whitespace anchors reject the
/// commented shapes regardless of which alternative would match.
fn is_removal_evidence(line: &str) -> bool {
    if line.trim_start().starts_with('#') {
        return false;
    }
    PERMISSIONS_BLOCK.is_match(line) || GRANTED_SCOPE.is_match(line)
}

impl Rule for RemovedPermissions {
    fn meta(&self) -> &RuleMeta {
        static META: RuleMeta = RuleMeta {
            id: "wf/removed-permissions",
            severity: Severity::Warning,
            confidence: Confidence::High,
            description: "Diff removes a workflow permissions block or a granted scope",
            authority: "https://docs.github.com/actions/security-for-github-actions/security-guides/automatic-token-authentication",
            remediation: "see the linked authority for the recommended fix",
        };
        &META
    }

    fn applies(&self, path: &str) -> bool {
        is_workflow(path)
    }

    fn check(&self, _path: &str, _content: &str, _policy: &Policy) -> Vec<Finding> {
        // Content-side evidence belongs to `wf/missing-permission`; this
        // rule only reads removal evidence through `check_diff`.
        Vec::new()
    }

    fn check_diff(&self, _path: &str, diff: &[ChangedFile]) -> Vec<Finding> {
        let mut findings = Vec::new();
        for f in diff {
            if !self.applies(&f.path) {
                continue;
            }
            // Churn guard: when the post-image (the diff's added lines)
            // still carries permissions evidence, nothing was lost.
            let retained = f
                .hunks
                .iter()
                .flat_map(|h| h.added_lines.iter())
                .any(|l| is_removal_evidence(l));
            if retained {
                continue;
            }
            let mut anchor: Option<u32> = None;
            for h in &f.hunks {
                let Some(start) = hunk_removed_start(&h.header) else {
                    continue;
                };
                for (i, line) in h.removed_lines.iter().enumerate() {
                    if is_removal_evidence(line) {
                        anchor.get_or_insert(start + i as u32);
                        break;
                    }
                }
            }
            if let Some(line) = anchor {
                findings.push(self.meta().finding(
                    &f.path,
                    line,
                    "this diff removes the workflow's permissions block (or a granted scope); the GITHUB_TOKEN falls back to the default (often too broad) policy for every remaining job".to_string(),
                ));
            }
        }
        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_inventory_yields_no_findings() {
        // Arrange: a workflow using an undeclared environment, default policy.
        let rule = EnvMismatch;
        let content = "jobs:\n  deploy:\n    environment: production\n";
        let policy = Policy::default();
        // Act: run with an empty protected list.
        let findings = rule.check("positive.yml", content, &policy);
        // Assert: no-op, never an error.
        assert!(findings.is_empty());
    }

    #[test]
    fn block_form_resolves_the_name_sub_key() {
        // Arrange: block-form environment with a `name:` sub-key, one protected.
        let rule = EnvMismatch;
        let content = "jobs:\n  deploy:\n    environment:\n      name: production\n";
        let policy = Policy {
            protected_environments: vec!["staging".to_string()],
            ..Policy::default()
        };
        // Act: run against the workflow.
        let findings = rule.check("positive.yml", content, &policy);
        // Assert: the block-form name resolves and fires once.
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "wf/env-mismatch");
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
