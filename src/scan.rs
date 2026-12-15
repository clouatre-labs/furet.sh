// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! `furet scan`: walk a tree, run rules, render a report.

use crate::findings::{Finding, Severity};
use crate::policy::Policy;
use crate::report::{OutputFormat, Report};
use crate::rules::registry;
use anyhow::Context;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Directories never scanned.
const SKIPPED_DIRS: &[&str] = &[".git", "node_modules", "target", ".venv"];

/// Options for a scan run.
pub struct ScanOptions {
    pub root: PathBuf,
    /// Explicit `--fail-on` override; falls back to the policy default.
    pub fail_on: Option<Severity>,
    pub excludes: Vec<String>,
    pub output: OutputFormat,
    /// Print a timing summary to stderr.
    pub verbose: bool,
}

/// Run the scan and return the exit code (0 clean, 1 findings at/above
/// `fail_on`; errors propagate as usage/env errors).
pub fn run(opts: &ScanOptions, policy: &Policy) -> anyhow::Result<i32> {
    let started = Instant::now();
    let (findings, files_scanned, rules_ms) = scan_tree(&opts.root, &opts.excludes)?;
    let duration_ms = started.elapsed().as_secs_f64() * 1000.0;
    if opts.verbose {
        eprintln!(
            "scan: {} rule(s), {} file(s), {:.1} ms",
            registry().len(),
            files_scanned,
            duration_ms
        );
    }
    let fail_on = opts.fail_on.unwrap_or(policy.fail_on);
    let report = Report::new(findings).with_timing(duration_ms, rules_ms);
    emit(&report, opts.output)?;
    let should_fail = report.findings.iter().any(|f| f.severity >= fail_on);
    Ok(if should_fail { 1 } else { 0 })
}

fn emit(report: &Report, output: OutputFormat) -> anyhow::Result<()> {
    match output {
        OutputFormat::Text => print!("{}", report.render_text()),
        OutputFormat::Json => println!("{}", report.render_json()?),
        OutputFormat::Sarif => println!("{}", report.render_sarif()?),
    }
    Ok(())
}

/// Walk the tree (sorted, deterministic) and collect findings plus per-rule
/// timing (ms) and the number of files scanned.
fn scan_tree(
    root: &Path,
    excludes: &[String],
) -> anyhow::Result<(Vec<Finding>, usize, BTreeMap<String, f64>)> {
    if !root.is_dir() {
        anyhow::bail!("scan path is not a directory: {}", root.display());
    }
    let mut acc = WalkAccum::default();
    let rules = registry();
    let ctx = crate::rules::load_context(root);
    walk(root, root, excludes, &rules, &ctx, &mut acc)?;
    let WalkAccum {
        mut findings,
        files_scanned,
        rules_ms,
    } = acc;
    findings.sort_by(|a, b| (&a.file, a.line, &a.rule_id).cmp(&(&b.file, b.line, &b.rule_id)));
    Ok((findings, files_scanned, rules_ms))
}

fn walk(
    root: &Path,
    dir: &Path,
    excludes: &[String],
    rules: &[Box<dyn crate::rules::Rule>],
    ctx: &crate::rules::RuleContext,
    acc: &mut WalkAccum,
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
            walk(root, &entry, excludes, rules, ctx, acc)?;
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
                    let start = Instant::now();
                    let found = rule.check_with(&rel, &content, ctx);
                    *acc.rules_ms.entry(rule.meta().id.to_string()).or_default() +=
                        start.elapsed().as_secs_f64() * 1000.0;
                    acc.findings.extend(found);
                }
            }
            acc.files_scanned += 1;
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

/// Mutable accumulation during the tree walk: findings plus timing counters.
#[derive(Default)]
struct WalkAccum {
    findings: Vec<Finding>,
    files_scanned: usize,
    rules_ms: BTreeMap<String, f64>,
}
