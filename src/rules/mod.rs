// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Rule contract and registry.

pub mod hygiene;
pub mod numeric;
pub mod parsing;
pub mod secrets;
pub mod workflow;

use crate::findings::Finding;
use serde::Deserialize;
use std::fs;
use std::path::Path;

/// Static metadata for a rule, surfaced by `furet rules list`.
#[derive(Debug, Clone)]
pub struct RuleMeta {
    pub id: &'static str,
    pub severity: crate::findings::Severity,
    pub confidence: crate::findings::Confidence,
    pub description: &'static str,
    /// URL of the authoritative source for this rule.
    pub authority: &'static str,
}

/// Per-run context threaded to rules that need repo-level configuration.
#[derive(Debug, Clone, Default)]
pub struct RuleContext {
    /// Protected environment names from `[environments]` in `furet.toml`.
    pub protected_environments: Vec<String>,
}

/// Load a rule context from a repo root. A missing or unparsable
/// `furet.toml` is a no-op (empty context), never an error.
pub fn load_context(root: &Path) -> RuleContext {
    let path = root.join("furet.toml");
    let Ok(content) = fs::read_to_string(path) else {
        return RuleContext::default();
    };
    #[derive(Deserialize, Default)]
    struct Config {
        #[serde(default)]
        environments: Inventory,
    }
    #[derive(Deserialize, Default)]
    struct Inventory {
        #[serde(default)]
        protected: Vec<String>,
    }
    let config: Config = toml::from_str(&content).unwrap_or(Config::default());
    RuleContext {
        protected_environments: config.environments.protected,
    }
}

/// A furet rule: a pure function from file content to findings,
/// with a path applicability predicate.
pub trait Rule: Sync {
    fn meta(&self) -> &RuleMeta;
    /// Whether the rule applies to a (repo-relative) path.
    fn applies(&self, path: &str) -> bool;
    /// Run the rule against one file's content.
    fn check(&self, path: &str, content: &str) -> Vec<Finding>;
    /// Run the rule with per-run context. Defaults to the pure `check`.
    fn check_with(&self, path: &str, content: &str, _ctx: &RuleContext) -> Vec<Finding> {
        self.check(path, content)
    }
    /// Whether findings are file-level (issue #105): such rules are
    /// exempt from the diff-mode added-lines filter and anchor at line 1.
    /// Only mechanical hygiene rules are file-level today.
    fn whole_file(&self) -> bool {
        false
    }
}

/// All registered rules, in stable order.
pub fn registry() -> Vec<Box<dyn Rule>> {
    vec![
        Box::new(hygiene::OversizeFile),
        Box::new(hygiene::GeneratedFile),
        Box::new(workflow::MissingPermission),
        Box::new(workflow::PullRequestTarget),
        Box::new(workflow::CronWindow),
        Box::new(workflow::EnvMismatch),
        Box::new(secrets::HardcodedSecret),
        Box::new(parsing::FailOpenCast),
        Box::new(parsing::UnknownToPermissive),
        Box::new(numeric::PercentBounds),
        Box::new(numeric::ConstantOrderOfMagnitude),
    ]
}
