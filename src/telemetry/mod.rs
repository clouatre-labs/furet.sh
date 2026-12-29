// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Telemetry: one best-effort JSONL run row per `furet review` (issue #203).
//!
//! Mirrors hwo's state log layout: after every review run, exactly one row
//! is appended to `${XDG_STATE_HOME:-$HOME/.local/state}/furet/<hostname>.jsonl`
//! (directory and file created on demand, one atomic `write(2)` per row on
//! an append-mode file, so concurrent runs never interleave partial lines).
//! The log is strictly best-effort: every failure is swallowed silently, so
//! a logging problem never changes the run's exit code, findings, stdout,
//! or stderr. Rows for runs that error before the gate (exit 2) carry zero
//! findings and a `skipped` decision layer with no reason.

use crate::findings::{Finding, Severity};
use serde::Serialize;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Process start instant, set once by [`mark_start`] from `main`.
static START: OnceLock<Instant> = OnceLock::new();

/// Record the process start instant; repeat calls are ignored.
pub fn mark_start() {
    let _ = START.set(Instant::now());
}

/// Milliseconds elapsed since [`mark_start`]; 0 if start was never stamped.
pub fn duration_ms() -> u64 {
    START.get().map_or(0, |t| t.elapsed().as_millis() as u64)
}

/// Findings counts per severity, in the row's key order.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Findings {
    pub info: u32,
    pub suggestion: u32,
    pub warning: u32,
    pub issue: u32,
}

/// One per-finding entry in a run row's `findings_detail` (issue #257):
/// rule id and severity always; the Layer 1 choice only when the decision
/// layer ran. No file paths, snippets, or diff content.
#[derive(Debug, Clone, Serialize)]
pub struct FindingRow {
    pub rule: String,
    pub severity: String,
    /// `keep` | `drop` | `escalate`; absent when the decision layer was
    /// skipped or failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub layer1: Option<&'static str>,
}

/// One JSONL run row; field declaration order is the log's key order.
#[derive(Debug, Clone, Serialize)]
pub struct RunRow {
    pub timestamp: String,
    pub ts: u64,
    pub repo: Option<String>,
    pub base: Option<String>,
    pub head: Option<String>,
    pub exit_code: u8,
    /// `on` | `skipped` | `failed`.
    pub decision_layer: &'static str,
    pub decision_layer_reason: Option<String>,
    pub findings: Findings,
    pub fail_on: String,
    pub version: String,
    /// Milliseconds from process start to row append.
    pub duration_ms: u64,
    /// Gate verdict: `approve` | `request_changes` | `needs_human`;
    /// `none` when the run errored before the gate (issue #216).
    pub verdict: &'static str,
    /// Outcome class: `gate` (reached the gate), `usage` (the invocation's
    /// own arguments were rejected), `environment` (pre-gate failure).
    pub exit_class: &'static str,
    /// One entry per Layer 0 finding (issue #257); omitted when empty so
    /// old and new rows interleave in the same JSONL file.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub findings_detail: Vec<FindingRow>,
}

impl RunRow {
    /// A row stamped at run start; the caller fills the rest as the run
    /// computes it and sets `exit_code` right before appending.
    pub fn new(base: Option<&str>) -> Self {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Self {
            timestamp: iso_utc(ts),
            ts,
            repo: None,
            base: base.map(str::to_string),
            head: None,
            exit_code: 0,
            decision_layer: "skipped",
            decision_layer_reason: None,
            findings: Findings::default(),
            fail_on: Severity::Issue.as_str().to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            duration_ms: 0,
            verdict: "none",
            exit_class: "environment",
            findings_detail: Vec::new(),
        }
    }
}

/// Count findings per severity for the row's `findings` object.
pub fn findings_counts(findings: &[Finding]) -> Findings {
    let mut counts = Findings::default();
    for f in findings {
        match f.severity {
            Severity::Info => counts.info += 1,
            Severity::Suggestion => counts.suggestion += 1,
            Severity::Warning => counts.warning += 1,
            Severity::Issue => counts.issue += 1,
        }
    }
    counts
}

/// State log path: `${XDG_STATE_HOME:-$HOME/.local/state}/furet/<hostname>.jsonl`.
pub fn state_file() -> PathBuf {
    let root = match std::env::var("XDG_STATE_HOME") {
        Ok(dir) if !dir.trim().is_empty() => PathBuf::from(dir),
        _ => PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".to_string()))
            .join(".local/state"),
    };
    root.join("furet").join(format!("{}.jsonl", hostname()))
}

/// Best-effort hostname: `HOSTNAME` env, else the `hostname` binary,
/// else `unknown`. Never fails.
pub fn hostname() -> String {
    if let Ok(host) = std::env::var("HOSTNAME") {
        let host = host.trim();
        if !host.is_empty() {
            return host.to_string();
        }
    }
    if let Ok(out) = Command::new("hostname").output()
        && out.status.success()
    {
        let host = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !host.is_empty() {
            return host;
        }
    }
    "unknown".to_string()
}

/// Best-effort `owner/name` slug from the origin remote URL (https or
/// ssh forms); `None` when there is no origin or the URL is unparseable.
pub fn repo_slug(repo_root: &Path) -> Option<String> {
    let output = Command::new("git")
        .args(["-C", repo_root.to_str()?, "remote", "get-url", "origin"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_slug(&String::from_utf8_lossy(&output.stdout))
}

/// Full id of the commit `rev` names; `None` when it does not resolve.
pub fn commit_id(repo_root: &Path, rev: &str) -> Option<String> {
    let spec = format!("{rev}^{{commit}}");
    let output = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args([
            "rev-parse",
            "--verify",
            "--quiet",
            "--end-of-options",
            &spec,
        ])
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Parse `owner/name` from a remote URL (https, ssh, or `ssh://` forms).
fn parse_slug(url: &str) -> Option<String> {
    let trimmed = url.trim().trim_end_matches('/');
    let trimmed = trimmed.strip_suffix(".git").unwrap_or(trimmed);
    let after_host = if let Some((_, path)) = trimmed.split_once("://") {
        path.split_once('/').map(|(_, rest)| rest)
    } else {
        trimmed.split_once(':').map(|(_, path)| path)
    }?;
    let parts: Vec<&str> = after_host.split('/').filter(|p| !p.is_empty()).collect();
    if parts.len() >= 2 {
        Some(format!("{}/{}", parts[0], parts[1]))
    } else {
        None
    }
}

/// Format epoch seconds as ISO 8601 UTC (`2026-12-22T15:09:39Z`).
pub fn iso_utc(epoch_secs: u64) -> String {
    let (year, month, day) = civil_from_days((epoch_secs / 86_400) as i64);
    let rem = epoch_secs % 86_400;
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year,
        month,
        day,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32; // [1, 12]
    (if month <= 2 { year + 1 } else { year }, month, day)
}

/// Append one row as a single atomic line, creating parent dirs and the
/// file on demand.
pub fn append_row_to(path: &Path, row: &RunRow) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut line = serde_json::to_string(row)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
    line.push('\n');
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(line.as_bytes())
}

/// Best-effort append to the state log: every failure is silent.
pub fn append_row(row: &RunRow) {
    let _ = append_row_to(&state_file(), row);
}

#[cfg(test)]
mod tests;
