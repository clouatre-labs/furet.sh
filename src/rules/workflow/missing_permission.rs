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
    Regex::new(
        r"(?im)^[ \t]*(?:-[ \t]*)?run:.*\bgh (?:pr|api)\b|^[ \t]+(?:-[ \t]*)?gh (?:pr|api)\b",
    )
    .expect("valid regex")
});

/// `gh pr` subcommands that only read pull request data (issue #263). The
/// list is a heuristic: per-gh-command token scopes are not officially
/// documented, so it is pinned by fixtures. Any other subcommand, known or
/// not, is write usage: unknown subcommands fail closed.
const PR_READ_SUBCOMMANDS: [&str; 5] = ["view", "list", "status", "diff", "checks"];

/// A `gh api` or `gh pr [-R <repo>] <sub>` mention. One that is only printed
/// (`echo "run gh pr create"`) counts as usage too: an accepted limit.
static GH_MENTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\bgh (?:api\b|pr\b(?:[ \t]+(?:-R[ \t]+|--repo[ \t=]+)\S+)?[ \t]*(?<sub>[a-z0-9-]*))",
    )
    .expect("valid regex")
});

/// A trailing comment. A quote after the `#` may mean the `#` is quoted
/// text (`--title "fix #1"`), so such a line is checked whole.
static TRAILING_COMMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\s#[^'"]*$"#).expect("valid regex"));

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
        if !super::PERMISSIONS_BLOCK.is_match(content) {
            // No permissions block: always fire (unchanged path).
            let line = line_at(content, usage.start());
            return vec![self.finding(path, line)];
        }
        // Scope-aware classification (issue #263): read usage passes under
        // any granted scope; write usage needs a write|all scope; unknown
        // `gh pr` subcommands fail closed; `gh api` still only needs any
        // granted scope.
        let granted = super::GRANTED_SCOPE.is_match(content);
        let write_scope = super::WRITE_SCOPE.is_match(content);
        for usage in GH_WRITE_USAGE.find_iter(content) {
            // Both shapes are anchored at a line start.
            let start = usage.start();
            let line = content[start..].lines().next().unwrap_or_default();
            let code = TRAILING_COMMENT.replace(line, "");
            // Every command on the line must be covered (issue #286).
            let satisfied = GH_MENTION
                .captures_iter(&code)
                .all(|caps| match caps.name("sub") {
                    None => granted,
                    Some(sub) => {
                        let sub = sub.as_str().to_ascii_lowercase();
                        write_scope || PR_READ_SUBCOMMANDS.contains(&sub.as_str())
                    }
                });
            if !satisfied {
                return vec![self.finding(path, line_at(content, start))];
            }
        }
        Vec::new()
    }
}

impl MissingPermission {
    fn finding(&self, path: &str, line: u32) -> Finding {
        self.meta().finding(path,
            line,
            "workflow runs `gh` commands implying write scopes but declares no permissions block granting them; the GITHUB_TOKEN falls back to the default (often too broad) policy".to_string(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_inside_quotes_does_not_hide_a_command() {
        // Arrange: a quoted ` #` precedes the command that needs a scope.
        for run in [
            r#"echo "PR #1" && gh pr merge 1"#,
            r#"gh pr view "fix #1" && gh api repos/x/y/releases"#,
        ] {
            let content = format!("permissions:\n  contents: read\nsteps:\n  - run: {run}\n");
            // Act
            let findings = MissingPermission.check("w.yml", &content, &Policy::default());
            // Assert
            assert_eq!(findings.len(), 1, "for: {run}");
        }
    }
}
