// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! `furet scan`: walk a tree, run rules, render a report.

use crate::findings::{Finding, Severity};
use crate::policy::Policy;
use crate::report::Report;
use crate::rules::registry;
use anyhow::Context;
use std::fs;
use std::path::{Path, PathBuf};

/// Directories never scanned.
const SKIPPED_DIRS: &[&str] = &[".git", "node_modules", "target", ".venv"];

/// Options for a scan run.
pub struct ScanOptions {
    pub root: PathBuf,
    /// Explicit `--fail-on` override; falls back to the policy default.
    pub fail_on: Option<Severity>,
    pub excludes: Vec<String>,
    pub sarif_output: Option<PathBuf>,
}

/// Run the scan and return the exit code (0 clean, 1 findings at/above
/// `fail_on`; errors propagate as usage/env errors).
pub fn run(opts: &ScanOptions, policy: &Policy) -> anyhow::Result<i32> {
    let findings = scan_tree(&opts.root, &opts.excludes)?;
    let fail_on = opts.fail_on.unwrap_or(policy.fail_on);
    let report = Report::new(findings);
    emit(&report, opts.output_target(), opts.sarif_output.as_deref())?;
    let should_fail = report.findings.iter().any(|f| f.severity >= fail_on);
    Ok(if should_fail { 1 } else { 0 })
}

enum OutputTarget {
    Text,
    Sarif,
}

impl ScanOptions {
    fn output_target(&self) -> OutputTarget {
        if self.sarif_output.is_some() {
            OutputTarget::Sarif
        } else {
            OutputTarget::Text
        }
    }
}

fn emit(report: &Report, target: OutputTarget, sarif_path: Option<&Path>) -> anyhow::Result<()> {
    match target {
        OutputTarget::Text => print!("{}", report.render_text()),
        OutputTarget::Sarif => {
            let sarif = report.render_sarif()?;
            let path = sarif_path.context("sarif output path missing")?;
            fs::write(path, sarif + "\n")
                .with_context(|| format!("failed to write SARIF to {}", path.display()))?;
        }
    }
    Ok(())
}

/// Walk the tree (sorted, deterministic) and collect findings.
fn scan_tree(root: &Path, excludes: &[String]) -> anyhow::Result<Vec<Finding>> {
    if !root.is_dir() {
        anyhow::bail!("scan path is not a directory: {}", root.display());
    }
    let mut findings = Vec::new();
    let rules = registry();
    let ctx = crate::rules::load_context(root);
    walk(root, root, excludes, &rules, &ctx, &mut findings)?;
    findings.sort_by(|a, b| (&a.file, a.line, &a.rule_id).cmp(&(&b.file, b.line, &b.rule_id)));
    Ok(findings)
}

fn walk(
    root: &Path,
    dir: &Path,
    excludes: &[String],
    rules: &[Box<dyn crate::rules::Rule>],
    ctx: &crate::rules::RuleContext,
    findings: &mut Vec<Finding>,
) -> anyhow::Result<()> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .with_context(|| format!("failed to read directory {}", dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    entries.sort();
    for entry in entries {
        let name = entry
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();
        if entry.is_dir() {
            if SKIPPED_DIRS.contains(&name.as_str()) {
                continue;
            }
            walk(root, &entry, excludes, rules, ctx, findings)?;
        } else {
            let rel = entry
                .strip_prefix(root)
                .unwrap_or(&entry)
                .to_string_lossy()
                .to_string();
            if excluded(&rel, &name, excludes) {
                continue;
            }
            let content = match fs::read_to_string(&entry) {
                Ok(c) => c,
                // Skip binaries and unreadable files; scanning is best-effort.
                Err(_) => continue,
            };
            for rule in rules {
                if rule.applies(&rel) {
                    findings.extend(rule.check_with(&rel, &content, ctx));
                }
            }
        }
    }
    Ok(())
}

/// An exclude matches if any path component equals it, or the file name ends with it.
fn excluded(rel: &str, name: &str, excludes: &[String]) -> bool {
    excludes
        .iter()
        .any(|x| rel.split('/').any(|c| c == x) || name.ends_with(x))
}
