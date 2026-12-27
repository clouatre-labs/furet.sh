// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! `furet scan`: walk a tree, run rules, render a report.

use crate::findings::{Finding, Severity};
use crate::policy::Policy;
use crate::report::{OutputFormat, Report, print_stdout};
use crate::rules::registry;
use crate::suppress;
use anyhow::Context;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Directories never scanned.
const SKIPPED_DIRS: &[&str] = &[".git", "node_modules", "target", ".venv"];

/// Options for a scan run.
pub struct ScanOptions {
    pub root: PathBuf,
    /// Explicit `--fail-on` override; falls back to the policy default.
    pub fail_on: Option<Severity>,
    pub excludes: Vec<String>,
    pub output: OutputFormat,
    /// Repo root whose `furet-suppress.toml` is checked for stale entries;
    /// set only for a whole-tree scan (repo root, no `--exclude`).
    pub suppress_root: Option<PathBuf>,
    /// Repo root whose `furet-suppress.toml` acceptances are honored
    /// (accepted findings are filtered and never fail the gate); set for
    /// any in-repo scan, including partial-tree (`--exclude`) scans.
    pub repo_root: Option<PathBuf>,
}

/// Run the scan and return the exit code (0 clean, 1 findings at/above
/// `fail_on`; errors propagate as usage/env errors).
pub fn run(opts: &ScanOptions, policy: &Policy) -> anyhow::Result<i32> {
    let findings = scan_tree(&opts.root, &opts.excludes, policy)?;
    // Honor acceptances from furet-suppress.toml (issue #268): a corrupt
    // file fails closed, matching `review`. Stale entries (issue #156)
    // are computed on the unfiltered findings, before any suppression is
    // applied, and only for a whole-tree scan.
    let suppressions = match opts.repo_root.as_deref() {
        Some(root) => suppress::load(root)?,
        None => None,
    };
    let (findings, suppressed) = match &suppressions {
        Some(list) => {
            let ignored = suppress::ignored_count(&findings, list);
            if ignored > 0 {
                eprintln!(
                    "ignored {ignored} suppression(s) in furet-suppress.toml for {}: secrets cannot be suppressed; remove the secret and rotate it",
                    suppress::SECRET_RULE
                );
            }
            if opts.suppress_root.is_some() {
                let stale = suppress::stale_entries(&findings, list);
                if !stale.is_empty() {
                    eprintln!(
                        "{} stale suppression(s) in furet-suppress.toml no longer match any finding; re-record or remove them",
                        stale.len()
                    );
                }
            }
            suppress::apply(findings, list)
        }
        None => (findings, 0),
    };
    if suppressed > 0 {
        eprintln!("{suppressed} finding(s) suppressed (furet-suppress.toml)");
    }
    let fail_on = opts.fail_on.unwrap_or(policy.fail_on);
    let report = Report::new(findings);
    emit(&report, opts.output)?;
    let should_fail = report.findings.iter().any(|f| f.severity >= fail_on);
    Ok(if should_fail { 1 } else { 0 })
}

fn emit(report: &Report, output: OutputFormat) -> anyhow::Result<()> {
    match output {
        OutputFormat::Text => print_stdout(&report.render_text()),
        OutputFormat::Json => print_stdout(&format!("{}\n", report.render_json()?)),
        OutputFormat::Sarif => print_stdout(&format!("{}\n", report.render_sarif()?)),
    }
    Ok(())
}

/// Walk the tree (sorted, deterministic) and collect findings. Inside a
/// git repository the file list comes from `git ls-files` (issue #102),
/// so `.gitignore`d paths are skipped and untracked-but-not-ignored files
/// are still scanned; outside a repo it falls back to a plain walk.
fn scan_tree(root: &Path, excludes: &[String], policy: &Policy) -> anyhow::Result<Vec<Finding>> {
    if !root.is_dir() {
        anyhow::bail!("scan path is not a directory: {}", root.display());
    }
    let mut findings = Vec::new();
    let rules = registry();
    if let Some(files) = ls_files(root) {
        for rel in files {
            let name = rel
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_string();
            let rel_str = rel.to_string_lossy().to_string();
            if excluded(&rel_str, &name, excludes) {
                continue;
            }
            let path = root.join(&rel);
            // Never follow symlinks, matching walk() (issue #170): a
            // tracked link could point outside the checkout or at /dev/zero.
            if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink()) {
                continue;
            }
            let Ok(content) = fs::read_to_string(&path) else {
                // Skip binaries and unreadable files; scanning is best-effort.
                continue;
            };
            for rule in rules.iter() {
                if rule.applies(&rel_str) {
                    findings.extend(rule.check(&rel_str, &content, policy));
                }
            }
        }
    } else {
        walk(root, root, excludes, &rules, policy, &mut findings)?;
    }
    findings.sort_by(|a, b| (&a.file, a.line, &a.rule_id).cmp(&(&b.file, b.line, &b.rule_id)));
    Ok(findings)
}

/// Tracked plus untracked-but-not-ignored files under `root`, relative
/// to it (issue #102: gitignore-aware scanning). `None` when `root` is
/// not inside a git repository — the caller falls back to a plain walk.
fn ls_files(root: &Path) -> Option<Vec<PathBuf>> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .arg("-c")
        .arg("core.quotePath=false")
        .args([
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let files = stdout
        .split('\0')
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .collect();
    Some(files)
}

fn walk(
    root: &Path,
    dir: &Path,
    excludes: &[String],
    rules: &[Box<dyn crate::rules::Rule>],
    policy: &Policy,
    findings: &mut Vec<Finding>,
) -> anyhow::Result<()> {
    let mut entries: Vec<(PathBuf, bool)> = fs::read_dir(dir)
        .with_context(|| format!("failed to read directory {}", dir.display()))?
        .filter_map(Result::ok)
        .filter_map(|e| {
            // file_type() never follows symlinks (issue #105): symlinked
            // directories and files pointing outside the tree are skipped
            // instead of followed, so the walk cannot loop or leak files
            // from outside the scan root.
            let ft = e.file_type().ok()?;
            if ft.is_symlink() {
                return None;
            }
            Some((e.path(), ft.is_dir()))
        })
        .collect();
    entries.sort();
    for (entry, is_dir) in entries {
        let name = entry
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();
        if is_dir {
            if SKIPPED_DIRS.contains(&name.as_str()) {
                continue;
            }
            walk(root, &entry, excludes, rules, policy, findings)?;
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
                    findings.extend(rule.check(&rel, &content, policy));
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
