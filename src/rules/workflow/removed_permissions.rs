// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Workflow permissions-removal rule (diff-mode removal evidence).

use super::{ADDED_SCOPE, GRANTED_SCOPE, PERMISSIONS_BLOCK, is_workflow};
use crate::diff::ChangedFile;
use crate::findings::{Confidence, Finding, Severity};
use crate::policy::Policy;
use crate::rules::{Rule, RuleMeta};
use regex::Regex;

/// Flag diffs that remove a workflow permissions block or a granted
/// scope (`permissions:` key, `pull-requests/contents: write`, write-all)
/// when the post-image no longer carries that evidence (churn guard).
///
/// The rule is a classifier (#264). Block-key removal dominates: a removed
/// `permissions:` key with no added `permissions:` line fires even when
/// unrelated scope lines are added elsewhere. Scope-only removal (a granted
/// `write|all` line removed while the block survives) is silenced when any
/// added scope line carries any value — a `write` -> `read` hardening is
/// a fix, not a regression.
///
/// A removed block is silent when the post-image keeps its top-level block
/// and every job has its own (#300): the block left with a deleted job.
/// Deleting a job still warns when a remaining job inherits the top-level
/// block, when another mapping follows `jobs:`, or when job ids are not
/// indented by two spaces.
///
/// Documented limitations: a scope legitimately moved between jobs in one
/// diff is silenced by the file-wide added-line check, and removing a
/// single scope line with no added scope line anywhere (block kept in
/// context) still fires — the known residual is left out of scope.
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

/// Whether the workflow keeps its top-level block and every job its own.
fn every_job_keeps_a_block(content: &str) -> bool {
    let Some((_, jobs)) = content.split_once("\njobs:") else {
        return false;
    };
    let ids = jobs
        .lines()
        .filter_map(|l| l.strip_prefix("  "))
        .filter(|l| l.starts_with(|c: char| !c.is_whitespace() && c != '#'))
        .count();
    let blocks = jobs
        .lines()
        .filter(|l| l.starts_with("    permissions:"))
        .count();
    ids > 0 && ids == blocks && content.lines().any(|l| l.starts_with("permissions:"))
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

    fn check_diff(&self, _path: &str, content: &str, diff: &[ChangedFile]) -> Vec<Finding> {
        let mut findings = Vec::new();
        for f in diff {
            if !self.applies(&f.path) {
                continue;
            }
            // Churn guard: classify the post-image (the diff's added
            // lines) file-wide, across all hunks, before anchoring on
            // removed lines. Block-key removal dominates; only scope-only
            // removal may be silenced by an added any-value scope line.
            // The patterns anchor on leading whitespace, so a full-line `#`
            // comment is never evidence on either side (issue #110).
            let added = |re: &Regex| {
                f.hunks
                    .iter()
                    .flat_map(|h| &h.added_lines)
                    .any(|l| re.is_match(l))
            };
            let mut block_removed = false;
            let mut anchor: Option<u32> = None;
            for h in &f.hunks {
                let Some(start) = hunk_removed_start(&h.header) else {
                    continue;
                };
                for (i, line) in h.removed_lines.iter().enumerate() {
                    let block = PERMISSIONS_BLOCK.is_match(line);
                    if block || GRANTED_SCOPE.is_match(line) {
                        block_removed |= block;
                        anchor.get_or_insert(start + i as u32);
                        break;
                    }
                }
            }
            let silencer = if block_removed {
                &PERMISSIONS_BLOCK
            } else {
                &ADDED_SCOPE
            };
            if let Some(line) = anchor
                && !added(silencer)
                && !(block_removed && every_job_keeps_a_block(content))
            {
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
