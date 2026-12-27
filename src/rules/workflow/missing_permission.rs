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
    // whitespace/`-` prefix (issue #110 guard semantics). The `cmd_run` and
    // `cmd_bare` groups distinguish `gh pr` from `gh api` for scope-aware
    // classification (issue #263); the `regex` crate forbids reusing one
    // name across alternation branches, so each shape carries its own.
    Regex::new(r"(?im)^[ \t]*(?:-[ \t]*)?run:.*\bgh (?<cmd_run>pr|api)\b|^[ \t]+(?:-[ \t]*)?gh (?<cmd_bare>pr|api)\b")
        .expect("valid regex")
});

/// `gh pr` subcommands that mutate pull request state (issue #263). The
/// list is a heuristic: per-gh-command token scopes are not officially
/// documented, so it is pinned by fixtures.
const PR_WRITE_SUBCOMMANDS: [&str; 8] = [
    "create", "merge", "edit", "close", "reopen", "comment", "review", "ready",
];

/// `gh pr` subcommands that only read pull request data (issue #263).
/// Anything outside this list (and the write list) is treated as write
/// usage: unknown subcommands fail closed.
const PR_READ_SUBCOMMANDS: [&str; 5] = ["view", "list", "status", "diff", "checks"];

/// The `gh pr <sub>` token on `line`, lowercased, if any.
fn gh_pr_subcommand(line: &str) -> Option<String> {
    let idx = line.to_ascii_lowercase().find("gh pr ")? + "gh pr ".len();
    let rest = &line[idx..];
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .unwrap_or(rest.len());
    Some(rest[..end].to_ascii_lowercase())
}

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
        for caps in GH_WRITE_USAGE.captures_iter(content) {
            let start = caps.get(0).expect("match 0").start();
            let line_start = content[..start].rfind('\n').map(|i| i + 1).unwrap_or(0);
            let line_end = content[start..]
                .find('\n')
                .map(|i| start + i)
                .unwrap_or(content.len());
            let line_text = &content[line_start..line_end];
            let cmd = caps
                .name("cmd_run")
                .or_else(|| caps.name("cmd_bare"))
                .expect("command group")
                .as_str();
            let needs_write = match cmd {
                "api" => {
                    if granted {
                        continue;
                    }
                    true
                }
                _ => match gh_pr_subcommand(line_text).as_deref() {
                    Some(sub) if PR_READ_SUBCOMMANDS.contains(&sub) => {
                        continue;
                    }
                    Some(sub) if PR_WRITE_SUBCOMMANDS.contains(&sub) => !write_scope,
                    // Unknown subcommand: fail closed (write usage).
                    _ => !write_scope,
                },
            };
            if needs_write {
                let line = line_at(content, start);
                return vec![self.finding(path, line)];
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
