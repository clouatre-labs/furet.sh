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
    /// Whole-tree scan (repo root, no `--exclude`): the only one that can
    /// judge `furet-suppress.toml` entries stale.
    pub whole_tree: bool,
    /// Repo root whose `furet-suppress.toml` acceptances are honored
    /// (accepted findings are filtered and never fail the gate); set for
    /// any in-repo scan, including partial-tree (`--exclude`) scans.
    pub repo_root: Option<PathBuf>,
}

/// Run the scan and return the exit code (0 clean, 1 findings at/above
/// `fail_on`; errors propagate as usage/env errors).
pub fn run(opts: &ScanOptions, policy: &Policy) -> anyhow::Result<i32> {
    let prefix = repo_prefix(&opts.root, opts.repo_root.as_deref());
    let findings = scan_tree(&opts.root, &prefix, &opts.excludes, policy)?;
    // Honor acceptances from furet-suppress.toml (issue #268): a corrupt
    // file fails closed, matching `review`. Stale entries (issue #156)
    // are computed on the unfiltered findings, before any suppression is
    // applied, and only for a whole-tree scan.
    let suppressions = match opts.repo_root.as_deref() {
        Some(root) => suppress::load(root)?,
        None => None,
    };
    let (findings, _) =
        suppress::apply_with_notices(findings, suppressions.as_deref(), opts.whole_tree);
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

/// `root` relative to its repository root; empty at that root or outside a
/// repository. Rules, fingerprints, and reports use repo-relative paths, as
/// `review` does, so a subdirectory scan agrees with a root scan (#343).
fn repo_prefix(root: &Path, repo_root: Option<&Path>) -> PathBuf {
    let relative = || {
        let root = root.canonicalize().ok()?;
        let repo_root = repo_root?.canonicalize().ok()?;
        Some(root.strip_prefix(repo_root).ok()?.to_path_buf())
    };
    relative().unwrap_or_default()
}

/// Walk the tree (sorted, deterministic) and collect findings. Inside a
/// git repository the file list comes from `git ls-files` (issue #102),
/// so `.gitignore`d paths are skipped and untracked-but-not-ignored files
/// are still scanned; outside a repo it falls back to a plain walk.
fn scan_tree(
    root: &Path,
    prefix: &Path,
    excludes: &[String],
    policy: &Policy,
) -> anyhow::Result<Vec<Finding>> {
    if !root.is_dir() {
        anyhow::bail!("scan path is not a directory: {}", root.display());
    }
    let files = match ls_files(root) {
        Some(files) => files,
        None => {
            let mut files = Vec::new();
            walk(root, root, &mut files)?;
            files
        }
    };
    let rules = registry();
    let mut findings = Vec::new();
    for rel in files {
        let name = rel.file_name().and_then(|n| n.to_str()).unwrap_or_default();
        let rel_str = rel.to_string_lossy();
        if excluded(&rel_str, name, excludes) {
            continue;
        }
        let path = root.join(&rel);
        // Never follow symlinks (issue #170): a tracked link could point
        // outside the checkout or at /dev/zero.
        if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink()) {
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            // Skip unreadable files; scanning is best-effort.
            continue;
        };
        // Decode invalid UTF-8 lossily so one stray byte hides nothing, unless
        // a NUL marks the file as binary (#291).
        let content = match String::from_utf8(bytes) {
            Ok(text) => text,
            Err(e) if e.as_bytes().contains(&0) => continue,
            Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
        };
        let reported = prefix.join(&rel);
        let reported = reported.to_string_lossy();
        for rule in rules.iter().filter(|r| r.applies(&reported)) {
            findings.extend(rule.check(&reported, &content, policy));
        }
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
    let mut files: Vec<_> = stdout
        .split('\0')
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .collect();
    // An unmerged path is listed once per index stage; the index is sorted,
    // so the repeats are adjacent (#290).
    files.dedup();
    Some(files)
}

/// Files under `dir`, relative to `root`, for scans outside a repository.
fn walk(root: &Path, dir: &Path, files: &mut Vec<PathBuf>) -> anyhow::Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .with_context(|| format!("failed to read directory {}", dir.display()))?
        .filter_map(Result::ok)
        .collect();
    entries.sort_by_key(fs::DirEntry::path);
    for entry in entries {
        // file_type() never follows symlinks (issue #105): symlinked
        // directories are not descended into, so the walk cannot loop or
        // leave the scan root; symlinked files are skipped by the caller.
        let Ok(ft) = entry.file_type() else { continue };
        let path = entry.path();
        if ft.is_dir() {
            if !SKIPPED_DIRS.iter().any(|d| entry.file_name() == *d) {
                walk(root, &path, files)?;
            }
        } else {
            files.push(path.strip_prefix(root).unwrap_or(&path).to_path_buf());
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
