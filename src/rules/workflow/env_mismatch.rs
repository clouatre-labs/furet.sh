// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Flag workflow `environment:` usage of names absent from the protected
//! environments inventory (`[environments]` in `furet.toml`, audit blocker 4).

use super::{is_workflow, line_at};
use crate::findings::{Confidence, Finding, Severity};
use crate::policy::Policy;
use crate::rules::{Rule, RuleMeta};
use regex::Regex;
use std::sync::LazyLock;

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
