// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Telemetry tests (cfg(test)): row helpers and JSONL append behavior.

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
