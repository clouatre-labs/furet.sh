// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Workflow permissions-removal rule (diff-mode removal evidence).

use super::{PERMISSIONS_BLOCK, is_workflow};
use crate::diff::ChangedFile;
use crate::findings::{Confidence, Finding, Severity};
use crate::policy::Policy;
use crate::rules::{Rule, RuleMeta};

/// Flag diffs that remove a workflow permissions block (the `permissions:`
/// key) when the diff adds no replacement (churn guard).
///
/// A removed block is silent when the post-image keeps its top-level block
/// and every job has its own (#300): the block left with a deleted job.
/// Deleting a job still warns when a remaining job inherits the top-level
/// block, when another mapping follows `jobs:`, or when job ids are not
/// indented by two spaces.
///
/// Documented limitation: an added `permissions:` line anywhere in the
/// file's diff silences the removal of another block.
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
            description: "Diff removes a workflow permissions block",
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
            // The `^\s*` anchor excludes full-line `#` comments on either
            // side (issue #110).
            let anchor = f.hunks.iter().find_map(|h| {
                let start = hunk_removed_start(&h.header)?;
                let i = h
                    .removed_lines
                    .iter()
                    .position(|l| PERMISSIONS_BLOCK.is_match(l))?;
                Some(start + i as u32)
            });
            let re_added = f
                .hunks
                .iter()
                .flat_map(|h| &h.added_lines)
                .any(|l| PERMISSIONS_BLOCK.is_match(l));
            if let Some(line) = anchor
                && !re_added
                && !every_job_keeps_a_block(content)
            {
                findings.push(self.meta().finding(
                    &f.path,
                    line,
                    "this diff removes the workflow's permissions block; the GITHUB_TOKEN falls back to the default (often too broad) policy for every remaining job".to_string(),
                ));
            }
        }
        findings
    }
}
