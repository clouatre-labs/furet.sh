// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Workflow permissions-removal rule (diff-mode removal evidence).

use super::is_workflow;
use crate::diff::ChangedFile;
use crate::findings::{Confidence, Finding, Severity};
use crate::policy::Policy;
use crate::rules::{Rule, RuleMeta};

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
    super::PERMISSIONS_BLOCK.is_match(line) || super::GRANTED_SCOPE.is_match(line)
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
