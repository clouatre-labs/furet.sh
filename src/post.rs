// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Optional PR posting (SPEC §9, §11): `--post` shells out to
//! `gh pr comment <pr> --body-file <tmp>`. Explicit opt-in; nothing
//! posts on its own. A posting failure is a warning, never an
//! exit-code change.

use anyhow::Context;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Comment body for a review report: a small markdown preamble with a
/// findings table, followed by the existing text report.
pub fn comment_body(report_text: &str, findings: &[crate::findings::Finding]) -> String {
    let mut out = String::from("## furet review\n\n");
    if findings.is_empty() {
        out.push_str("No findings.\n");
    } else {
        out.push_str("| Severity | Rule | Location |\n|---|---|---|\n");
        for f in findings {
            out.push_str(&format!(
                "| {} | {} | `{}:{}` |\n",
                f.severity, f.rule_id, f.file, f.line
            ));
        }
        out.push('\n');
    }
    out.push_str("<!-- furet report -->\n\n```\n");
    out.push_str(report_text);
    out.push_str("```\n");
    out
}

/// Post `body` as a comment on PR `pr` using the `gh` binary at `gh`.
/// The body goes through a temp file (`--body-file`) so it is never
/// mangled by shell quoting.
pub fn post_comment_with(gh: &Path, pr: u64, body: &str) -> anyhow::Result<()> {
    // Process id plus a monotonic counter: timestamp granularity is
    // coarse enough that two parallel callers can share the same
    // instant, and a shared temp dir would make one caller's cleanup
    // delete another caller's body file mid-post.
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "furet-comment-{}-{}-{}",
        std::process::id(),
        seq,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default()
    ));
    std::fs::create_dir_all(&dir).context("failed to create temp dir for comment body")?;
    let body_file: PathBuf = dir.join("comment.md");
    std::fs::write(&body_file, body).context("failed to write comment body file")?;
    let output = std::process::Command::new(gh)
        .args(["pr", "comment", &pr.to_string(), "--body-file"])
        .arg(&body_file)
        .output();
    let _ = std::fs::remove_file(&body_file);
    let output = output.with_context(|| format!("failed to execute {}", gh.display()))?;
    if !output.status.success() {
        anyhow::bail!(
            "gh pr comment failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

/// Post via `gh` resolved from `PATH`.
pub fn post_comment(pr: u64, body: &str) -> anyhow::Result<()> {
    post_comment_with(Path::new("gh"), pr, body)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::report::Report;
    use std::os::unix::fs::PermissionsExt;

    /// Create a directory containing a fake `gh` executable that records
    /// its argv to a log file and exits with the given code.
    fn fake_gh(exit_code: i32) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "furet-test-gh-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("argv.log");
        let script = format!(
            "#!/bin/sh\nprintf '%s\n' \"$@\" >> {log}\ncat \"$5\" >> {log}\nexit {code}\n",
            log = log.display(),
            code = exit_code
        );
        let gh = dir.join("gh");
        std::fs::write(&gh, script).unwrap();
        std::fs::set_permissions(&gh, std::fs::Permissions::from_mode(0o755)).unwrap();
        (dir, log)
    }

    #[test]
    fn posts_comment_via_gh_with_body_file() {
        // Arrange: fake gh that succeeds and logs its argv.
        let (dir, log) = fake_gh(0);
        let gh = dir.join("gh");
        // Act: post a small comment.
        post_comment_with(&gh, 42, "hello\nworld").unwrap();
        // Assert: gh was invoked as `pr comment 42 --body-file <tmp>` and
        // the body file carried the body.
        let argv = std::fs::read_to_string(&log).unwrap();
        let mut lines = argv.lines();
        assert_eq!(lines.next(), Some("pr"));
        assert_eq!(lines.next(), Some("comment"));
        assert_eq!(lines.next(), Some("42"));
        assert_eq!(lines.next(), Some("--body-file"));
        let body_file = PathBuf::from(lines.next().unwrap());
        // The fake gh also cats the body file; its contents land after the
        // argv (furet deletes the body file after posting).
        assert_eq!(lines.next(), Some("hello"));
        assert_eq!(lines.next(), Some("world"));
        assert!(!body_file.exists(), "body file should be cleaned up");
    }

    #[test]
    fn gh_failure_is_an_error_with_stderr() {
        // Arrange: fake gh that fails.
        let (dir, _log) = fake_gh(1);
        let gh = dir.join("gh");
        // Act / Assert: posting fails (main.rs turns this into a warning).
        let err = post_comment_with(&gh, 7, "body").unwrap_err();
        assert!(
            err.to_string().contains("gh pr comment failed"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn comment_body_has_preamble_table_and_report() {
        // Arrange: one finding plus its text report.
        let findings = vec![crate::findings::Finding {
            rule_id: "wf/missing-permission".into(),
            severity: crate::findings::Severity::Issue,
            confidence: crate::findings::Confidence::High,
            file: ".github/workflows/ci.yml".into(),
            line: 31,
            message: "m".into(),
            remediation: "r".into(),
            authority: "https://example.test".into(),
            origin: crate::findings::Origin::Rule,
        }];
        let report = crate::report::Report::new(findings).render_text();
        // Act: build the comment body.
        let body = comment_body(&report, &Report::new(Vec::new()).findings);
        // Assert: empty case, then table row and fenced report with findings.
        assert!(body.starts_with("## furet review\n\nNo findings."));
        let findings = vec![crate::findings::Finding {
            rule_id: "wf/missing-permission".into(),
            severity: crate::findings::Severity::Issue,
            confidence: crate::findings::Confidence::High,
            file: ".github/workflows/ci.yml".into(),
            line: 31,
            message: "m".into(),
            remediation: "r".into(),
            authority: "https://example.test".into(),
            origin: crate::findings::Origin::Rule,
        }];
        let body = comment_body(&report, &findings);
        assert!(body.contains("| issue | wf/missing-permission | `.github/workflows/ci.yml:31` |"));
        assert!(body.contains(&report));
    }
}
