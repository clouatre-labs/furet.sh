// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Rule contract and registry.

pub mod hygiene;
pub mod numeric;
pub mod parsing;
pub mod secrets;
pub mod workflow;

use crate::findings::Finding;
use crate::policy::Policy;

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

/// A furet rule: a pure function from file content to findings,
/// with a path applicability predicate.
pub trait Rule: Sync {
    fn meta(&self) -> &RuleMeta;
    /// Whether the rule applies to a (repo-relative) path.
    fn applies(&self, path: &str) -> bool;
    /// Run the rule against one file's content.
    fn check(&self, path: &str, content: &str) -> Vec<Finding>;
    /// Run the rule with the loaded policy (e.g. `[environments]`).
    /// Defaults to the pure `check`.
    fn check_with(&self, path: &str, content: &str, _policy: &Policy) -> Vec<Finding> {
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
