// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Rule contract and registry.

pub mod hygiene;
pub mod numeric;
pub mod parsing;
pub mod secrets;
pub mod workflow;

use crate::diff::ChangedFile;
use crate::findings::{Confidence, Finding, Origin, Severity};
use crate::policy::Policy;

/// Static metadata for a rule, surfaced by `furet rules list`.
#[derive(Debug, Clone)]
pub struct RuleMeta {
    pub id: &'static str,
    pub severity: Severity,
    pub confidence: Confidence,
    pub description: &'static str,
    /// URL of the authoritative source for this rule.
    pub authority: &'static str,
    /// Default fix guidance attached to every finding.
    pub remediation: &'static str,
}

impl RuleMeta {
    /// A finding of this rule at `path:line`.
    pub fn finding(&self, path: &str, line: u32, message: String) -> Finding {
        Finding {
            rule_id: self.id.to_string(),
            severity: self.severity,
            confidence: self.confidence,
            file: path.to_string(),
            line,
            message,
            remediation: self.remediation.to_string(),
            authority: self.authority.to_string(),
            origin: Origin::Rule,
        }
    }
}

/// A furet rule: a pure function from file content to findings,
/// with a path applicability predicate.
pub trait Rule: Sync {
    fn meta(&self) -> &RuleMeta;
    /// Whether the rule applies to a (repo-relative) path.
    fn applies(&self, path: &str) -> bool;
    /// Run the rule against one file's content with the loaded policy
    /// (only `wf/env-mismatch` reads it, for `[environments]`).
    fn check(&self, path: &str, content: &str, policy: &Policy) -> Vec<Finding>;
    /// Run the rule against the parsed diff for one changed file
    /// (diff-mode removal evidence). Default: no findings, so existing
    /// rules are unaffected. Rules never see raw diff text: the harness
    /// and `review` perform the parsing, rules stay pure. `removed_lines`
    /// stays internal here and is never serialized into any payload.
    /// `content` is the file's post-image.
    fn check_diff(&self, _path: &str, _content: &str, _diff: &[ChangedFile]) -> Vec<Finding> {
        Vec::new()
    }
    /// Whether `review` runs the rule on this changed file, given its
    /// post-image content and parsed diff. `scan` has no diff and never asks.
    fn applies_to_change(&self, _content: &str, _file: &ChangedFile) -> bool {
        true
    }
    /// Whether findings are file-level (issue #105): such rules are
    /// exempt from the diff-mode added-lines filter. File-level today:
    /// `hygiene/*` (anchored at line 1), `wf/missing-permission` and
    /// `wf/pull-request-target` (anchored at the matching line).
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
        Box::new(workflow::RemovedPermissions),
        Box::new(secrets::HardcodedSecret),
        Box::new(parsing::FailOpenCast),
        Box::new(parsing::UnknownToPermissive),
        Box::new(numeric::PercentBounds),
        Box::new(numeric::ConstantOrderOfMagnitude),
    ]
}
