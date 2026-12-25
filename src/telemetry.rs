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

/// One JSONL run row; field declaration order is the log's key order.
#[derive(Debug, Clone, Serialize)]
pub struct RunRow {
    pub timestamp: String,
    pub ts: u64,
    pub repo: Option<String>,
    pub base: Option<String>,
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
            exit_code: 0,
            decision_layer: "skipped",
            decision_layer_reason: None,
            findings: Findings::default(),
            fail_on: Severity::Issue.as_str().to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            duration_ms: 0,
            verdict: "none",
            exit_class: "environment",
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
mod tests {
    use super::{Findings, RunRow, append_row_to, iso_utc, parse_slug};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;

    fn row(base: Option<&str>) -> RunRow {
        RunRow::new(base)
    }

    fn temp_dir(label: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "furet-test-telemetry-{label}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn iso_utc_renders_the_issue_example_vector() {
        // Arrange: the epoch from issue #203's example row.
        // Act: format it.
        let stamp = iso_utc(1_797_952_179);
        // Assert: matches the issue's timestamp field.
        assert_eq!(stamp, "2026-12-22T15:09:39Z");
    }

    #[test]
    fn iso_utc_handles_epoch_zero_and_far_future_dates() {
        // Arrange: two known epoch boundaries.
        // Act + Assert: epoch start and a post-2038 date render correctly.
        assert_eq!(iso_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso_utc(4_102_444_800), "2100-01-01T00:00:00Z");
    }

    #[test]
    fn row_serializes_single_line_with_keys_in_issue_order() {
        // Arrange: a row with every field set, including a multi-line reason.
        let mut run_row = row(Some("origin/main"));
        run_row.exit_code = 1;
        run_row.decision_layer = "skipped";
        run_row.decision_layer_reason = Some("timeout\ncause".to_string());
        run_row.findings = Findings {
            info: 1,
            suggestion: 2,
            warning: 0,
            issue: 0,
        };
        run_row.fail_on = "issue".to_string();
        // Act: serialize.
        let line = serde_json::to_string(&run_row).expect("serialize row");
        // Assert: one physical line (the newline is escaped) with the
        // issue's key order.
        assert!(!line.contains('\n'), "line: {line}");
        assert!(line.contains("\\n"), "reason newline must be escaped");
        assert!(line.starts_with("{\"timestamp\":\""), "line: {line}");
        let keys = [
            "\"ts\":",
            "\"repo\":",
            "\"base\":",
            "\"exit_code\":",
            "\"decision_layer\":",
            "\"decision_layer_reason\":",
            "\"findings\":",
            "\"fail_on\":",
            "\"version\":",
            "\"duration_ms\":",
            "\"verdict\":",
            "\"exit_class\":",
        ];
        let mut cursor = 0;
        for key in keys {
            let at = line[cursor..]
                .find(key)
                .unwrap_or_else(|| panic!("missing {key} in order: {line}"));
            cursor += at + key.len();
        }
    }

    #[test]
    fn run_row_new_defaults_duration_ms_to_zero() {
        // Arrange + Act: a fresh row with no duration stamped.
        let run_row = RunRow::new(None);
        // Assert: duration_ms defaults to 0.
        assert_eq!(run_row.duration_ms, 0);
    }

    #[test]
    fn run_row_new_defaults_verdict_and_exit_class_to_pre_gate() {
        // Arrange + Act: a fresh row before the flow ran (issue #216).
        let run_row = RunRow::new(None);
        // Assert: pre-gate defaults; serde_json round-trips `as_str` values.
        assert_eq!(run_row.verdict, "none");
        assert_eq!(run_row.exit_class, "environment");
        let value = serde_json::to_value(&run_row).expect("serialize row");
        assert_eq!(value["verdict"], "none");
        assert_eq!(value["exit_class"], "environment");
    }

    #[test]
    fn verdict_as_str_matches_the_report_json_spelling() {
        // Arrange: the three gate verdicts.
        // Act + Assert: `as_str` matches the `furet.report/v1` snake_case
        // spelling the serde rename produces (issue #216).
        use crate::policy::Verdict;
        assert_eq!(Verdict::Approve.as_str(), "approve");
        assert_eq!(Verdict::RequestChanges.as_str(), "request_changes");
        assert_eq!(Verdict::NeedsHuman.as_str(), "needs_human");
    }

    #[test]
    fn parse_slug_reads_https_ssh_and_ssh_url_forms() {
        // Arrange: the three common origin URL shapes plus a non-repo URL.
        // Act + Assert: each parses to owner/name; the bare host fails.
        assert_eq!(
            parse_slug("https://github.com/clouatre-labs/furet.sh.git\n"),
            Some("clouatre-labs/furet.sh".to_string())
        );
        assert_eq!(
            parse_slug("git@github.com:clouatre-labs/furet.sh.git"),
            Some("clouatre-labs/furet.sh".to_string())
        );
        assert_eq!(
            parse_slug("ssh://git@github.com/clouatre-labs/furet.sh"),
            Some("clouatre-labs/furet.sh".to_string())
        );
        assert_eq!(parse_slug("https://github.com/solo"), None);
    }

    #[test]
    fn append_row_to_creates_missing_dirs_and_one_parseable_line() {
        // Arrange: a state path whose parents do not exist yet.
        let path = temp_dir("append").join("furet").join("host.jsonl");
        // Act: append one row.
        append_row_to(&path, &row(Some("origin/main"))).expect("append row");
        // Assert: the file holds exactly one line that parses as JSON.
        let content = std::fs::read_to_string(&path).expect("read log");
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 1);
        let value: serde_json::Value = serde_json::from_str(lines[0]).expect("parse row");
        assert_eq!(value["base"], "origin/main");
        assert_eq!(value["exit_code"], 0);
        assert_eq!(value["decision_layer"], "skipped");
    }

    #[test]
    fn concurrent_appends_never_interleave_partial_lines() {
        // Arrange: one shared log file; 8 writers x 25 rows each, tagged
        // by writer id in exit_code.
        let path = temp_dir("concurrent").join("furet").join("host.jsonl");
        std::fs::create_dir_all(path.parent().unwrap()).expect("create dir");
        // Act: append from scoped threads.
        thread::scope(|scope| {
            for writer in 0..8u8 {
                let path = path.clone();
                scope.spawn(move || {
                    for _ in 0..25 {
                        let mut run_row = row(None);
                        run_row.exit_code = writer;
                        append_row_to(&path, &run_row).expect("append row");
                    }
                });
            }
        });
        // Assert: 200 complete, parseable lines with no tearing; line order
        // across writers is arbitrary, but each line belongs to exactly one
        // writer and every writer contributed exactly 25 rows.
        let content = std::fs::read_to_string(&path).expect("read log");
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 200);
        let mut per_writer = [0usize; 8];
        for (index, line) in lines.iter().enumerate() {
            let value: serde_json::Value =
                serde_json::from_str(line).unwrap_or_else(|err| panic!("line {index}: {err}"));
            let writer = value["exit_code"].as_u64().unwrap_or(8) as usize;
            assert!(writer < 8, "line {index} torn or misattributed: {line}");
            per_writer[writer] += 1;
        }
        assert!(
            per_writer.iter().all(|&count| count == 25),
            "per_writer: {per_writer:?}"
        );
    }
}
