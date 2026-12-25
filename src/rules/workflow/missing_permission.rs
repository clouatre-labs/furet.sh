// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Flag `gh pr` / `gh api` usage without a least-privilege permissions block.

use super::{is_workflow, line_at};
use crate::findings::{Confidence, Finding, Severity};
use crate::policy::Policy;
use crate::rules::{Rule, RuleMeta};
use regex::Regex;
use std::sync::LazyLock;

pub struct MissingPermission;

static GH_WRITE_USAGE: LazyLock<Regex> = LazyLock::new(|| {
    // Two shapes: `gh` on the same line as `run:` (single-line step), or a
    // bare indented `gh` line (multiline `run: |` block, issue #114). A
    // full-line comment can never match: `#` or `- #` breaks the leading
    // whitespace/`-` prefix (issue #110 guard semantics).
    Regex::new(r"(?im)^[ \t]*(?:-[ \t]*)?run:.*\bgh (pr|api)\b|^[ \t]+(?:-[ \t]*)?gh (pr|api)\b")
        .expect("valid regex")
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
        if super::PERMISSIONS_BLOCK.is_match(content) && super::GRANTED_SCOPE.is_match(content) {
            return Vec::new();
        }
        let line = line_at(content, usage.start());
        vec![self.meta().finding(path,
            line,
            "workflow runs `gh` commands implying write scopes but declares no permissions block granting them; the GITHUB_TOKEN falls back to the default (often too broad) policy".to_string(),
        )]
    }
}
