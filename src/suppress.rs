// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Acceptance tracking: repo-root `furet-suppress.toml` (issue #90).
//!
//! A suppression is an FNV-1a fingerprint over rule id, file path, line
//! number, and a normalized message hash (issue #100: the line is
//! included so one suppression can never cross-out identical findings on
//! different lines of the same file). The file lists accepted findings
//! with an optional human reason; `review --record` merges the current
//! run's findings into it, sorted and deduplicated; entries that no
//! longer match any finding are reported as stale.
//!
//! `sec/hardcoded-secret` findings are never suppressible (issue #168):
//! their redacted message keeps only the first 4 chars and the length, so
//! a fingerprint cannot tell two same-shape keys apart. Remove and rotate.

use crate::findings::Finding;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

/// The on-disk shape of `furet-suppress.toml`.
#[derive(Debug, Default, Serialize, Deserialize)]
struct SuppressFile {
    #[serde(default)]
    findings: Vec<SuppressedFinding>,
    /// Undeclared top-level keys, kept so [`load`] can warn on them.
    #[serde(flatten, skip_serializing)]
    unknown: BTreeMap<String, toml::Value>,
}

/// One accepted finding: its fingerprint plus an optional reason.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuppressedFinding {
    pub fingerprint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Collapse all whitespace runs to single spaces and trim; fingerprints
/// must not change when only surrounding formatting shifts.
fn normalize_message(message: &str) -> String {
    message.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Hand-rolled FNV-1a 64-bit hash (issue #100): stable across runs and
/// platforms, with no `DefaultHasher` algorithm-drift dependency.
fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Stable short fingerprint for a finding: 16 hex chars from FNV-1a over
/// rule id, file path, line number, and normalized message. The output
/// is short/non-secret-shaped so the file itself never trips secret
/// scanners (self-scan safety).
pub fn fingerprint(rule_id: &str, file: &str, line: u32, message: &str) -> String {
    let mut data = Vec::new();
    data.extend_from_slice(rule_id.as_bytes());
    data.push(0);
    data.extend_from_slice(file.as_bytes());
    data.push(0);
    data.extend_from_slice(&line.to_le_bytes());
    data.push(0);
    data.extend_from_slice(normalize_message(message).as_bytes());
    format!("{:016x}", fnv1a(&data))
}

/// Fingerprint for a full [`Finding`].
pub fn fingerprint_finding(f: &Finding) -> String {
    fingerprint(&f.rule_id, &f.file, f.line, &f.message)
}

/// The rule whose findings are never recorded or suppressed (issue #168).
pub const SECRET_RULE: &str = "sec/hardcoded-secret";

/// Whether a finding may be recorded into or suppressed by the file.
pub fn is_suppressible(f: &Finding) -> bool {
    f.rule_id != SECRET_RULE
}

/// Load `furet-suppress.toml` from the repo root (issue #99: resolved via
/// `git rev-parse --show-toplevel`, not the invocation cwd). A missing file
/// is a transparent no-op (`Ok(None)`); a corrupt file is a loud
/// environment error (fail closed, exit 2 via main). Unknown top-level
/// keys warn on stderr.
pub fn load(repo_root: &Path) -> anyhow::Result<Option<Vec<SuppressedFinding>>> {
    let Some(file) = read(repo_root)? else {
        return Ok(None);
    };
    for key in file.unknown.keys() {
        eprintln!("unknown top-level key {key:?} in furet-suppress.toml; ignored");
    }
    Ok(Some(file.findings))
}

fn read(repo_root: &Path) -> anyhow::Result<Option<SuppressFile>> {
    let path = repo_root.join("furet-suppress.toml");
    if !path.is_file() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(&path)
        .map_err(|e| anyhow::anyhow!("suppress file not readable: {}: {e}", path.display()))?;
    toml::from_str(&text)
        .map(Some)
        .map_err(|e| anyhow::anyhow!("corrupt suppress file {}: {e}", path.display()))
}

/// Merge `findings` into the repo root's `furet-suppress.toml`,
/// sorted by fingerprint and deduplicated. Existing entries and their
/// reasons are preserved; only new fingerprints are appended. Findings
/// that are not [`is_suppressible`] are never written.
pub fn merge_and_save(repo_root: &Path, findings: &[Finding]) -> anyhow::Result<()> {
    let mut entries = read(repo_root)?.unwrap_or_default().findings;
    for f in findings.iter().filter(|f| is_suppressible(f)) {
        let fp = fingerprint_finding(f);
        if !entries.iter().any(|e| e.fingerprint == fp) {
            entries.push(SuppressedFinding {
                fingerprint: fp,
                reason: None,
            });
        }
    }
    entries.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
    let file = SuppressFile {
        findings: entries,
        ..Default::default()
    };
    let body = toml::to_string_pretty(&file)?;
    let header = "# Accepted findings (furet-suppress.toml).\n\
                  # Created by `furet review --record`. Fingerprints cover rule id,\n\
                  # file path, line number, and normalized message (FNV-1a); a\n\
                  # moved finding no longer matches, so re-record to refresh\n\
                  # entries after upgrades or line shifts.\n";
    std::fs::write(
        repo_root.join("furet-suppress.toml"),
        format!("{header}{body}"),
    )?;
    Ok(())
}

/// Filter `findings` against loaded suppressions; returns the kept
/// findings and the suppressed count. Findings that are not
/// [`is_suppressible`] are always kept, even when an entry matches.
pub fn apply(findings: Vec<Finding>, suppressions: &[SuppressedFinding]) -> (Vec<Finding>, usize) {
    let total = findings.len();
    let kept: Vec<Finding> = findings
        .into_iter()
        .filter(|f| !is_suppressible(f) || !is_listed(f, suppressions))
        .collect();
    let suppressed = total - kept.len();
    (kept, suppressed)
}

/// [`apply`] the loaded suppressions, reporting on stderr the entries that
/// cannot apply to secrets, the stale ones when `whole_tree` findings make
/// staleness decidable (issue #156), and the suppressed count.
pub fn apply_with_notices(
    findings: Vec<Finding>,
    suppressions: Option<&[SuppressedFinding]>,
    whole_tree: bool,
) -> (Vec<Finding>, usize) {
    let Some(list) = suppressions else {
        return (findings, 0);
    };
    let ignored = ignored_count(&findings, list);
    if ignored > 0 {
        eprintln!(
            "ignored {ignored} suppression(s) in furet-suppress.toml for {SECRET_RULE}: secrets cannot be suppressed; remove the secret and rotate it"
        );
    }
    if whole_tree {
        let stale = stale_entries(&findings, list).len();
        if stale > 0 {
            eprintln!(
                "{stale} stale suppression(s) in furet-suppress.toml no longer match any finding; re-record or remove them"
            );
        }
    }
    let (findings, suppressed) = apply(findings, list);
    if suppressed > 0 {
        eprintln!("{suppressed} finding(s) suppressed (furet-suppress.toml)");
    }
    (findings, suppressed)
}

/// Count findings that match an entry but are not [`is_suppressible`]:
/// entries [`apply`] ignores, reported on stderr by `review`.
pub fn ignored_count(findings: &[Finding], suppressions: &[SuppressedFinding]) -> usize {
    findings
        .iter()
        .filter(|f| !is_suppressible(f) && is_listed(f, suppressions))
        .count()
}

fn is_listed(f: &Finding, suppressions: &[SuppressedFinding]) -> bool {
    let fp = fingerprint_finding(f);
    suppressions.iter().any(|s| s.fingerprint == fp)
}

/// Suppression entries matching none of `findings`: stale acceptances
/// that should be re-recorded or removed (issue #100).
pub fn stale_entries<'a>(
    findings: &[Finding],
    suppressions: &'a [SuppressedFinding],
) -> Vec<&'a SuppressedFinding> {
    let current: std::collections::HashSet<String> =
        findings.iter().map(fingerprint_finding).collect();
    suppressions
        .iter()
        .filter(|s| !current.contains(&s.fingerprint))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{
        SECRET_RULE, SuppressedFinding, apply, fingerprint, fingerprint_finding, ignored_count,
        load, merge_and_save, stale_entries,
    };
    use crate::findings::{Confidence, Finding, Origin, Severity};
    use std::path::PathBuf;

    fn sample(line: u32, message: &str) -> Finding {
        Finding {
            rule_id: "wf/pull-request-target".to_string(),
            severity: Severity::Issue,
            confidence: Confidence::High,
            file: "secret.py".to_string(),
            line,
            message: message.to_string(),
            remediation: "rotate it".to_string(),
            authority: "https://example.invalid".to_string(),
            origin: Origin::Rule,
        }
    }

    #[test]
    fn fingerprint_distinguishes_lines_and_normalizes_whitespace() {
        // Arrange: two findings identical except internal whitespace, plus
        // the same message on a different line (the cross-suppression bug
        // #100 fixes).
        let a = fingerprint_finding(&sample(10, "found api key 0123…[32 chars redacted]"));
        let b = fingerprint_finding(&sample(10, "found  api key \t 0123…[32 chars redacted]"));
        let moved = fingerprint_finding(&sample(99, "found api key 0123…[32 chars redacted]"));
        // Act + Assert: whitespace drift keeps the fingerprint; a line
        // change yields a distinct fingerprint (fail closed on drift).
        assert_eq!(a, b);
        assert_ne!(a, moved);
        assert_ne!(
            a,
            fingerprint_finding(&sample(10, "found api key 9999…[32 chars redacted]"))
        );
    }

    #[test]
    fn fingerprint_is_short_hex_not_secret_shaped() {
        // Arrange: a typical finding.
        // Act
        let fp = fingerprint("sec/hardcoded-secret", "secret.py", 3, "msg");
        // Assert: 16 lowercase hex chars — no secret-shaped run, safe for self-scan.
        assert_eq!(fp.len(), 16);
        assert!(fp.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn load_missing_file_is_noop_and_corrupt_file_is_error() {
        // Arrange: a temp dir without (then with) a corrupt suppress file.
        let dir = std::env::temp_dir().join(format!("furet-suppress-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let prev = std::env::current_dir().unwrap();
        std::env::set_current_dir(&dir).unwrap();
        // Act + Assert: missing file is a no-op.
        assert!(load(std::path::Path::new(".")).unwrap().is_none());
        std::fs::write("furet-suppress.toml", "not [ valid toml").unwrap();
        // Act + Assert: corrupt file is a loud error (fail closed).
        assert!(load(std::path::Path::new(".")).is_err());
        std::env::set_current_dir(prev).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn merge_and_save_sorts_dedups_and_preserves_reasons() {
        // Arrange: temp dir, one pre-existing entry with a reason, two findings.
        let dir = std::env::temp_dir().join(format!("furet-merge-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path: PathBuf = dir.join("furet-suppress.toml");
        let known = fingerprint("wf/pull-request-target", "secret.py", 1, "found api key");
        std::fs::write(
            &path,
            format!("[[findings]]\nfingerprint = \"{known}\"\nreason = \"accepted by owner\"\n"),
        )
        .unwrap();
        let findings = vec![sample(1, "found api key"), sample(2, "found other")];
        // Act
        merge_and_save(&dir, &findings).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        // Assert: sorted fingerprints, no duplicate for the known entry, reason kept.
        let parsed: toml::Value = toml::from_str(&text).unwrap();
        let entries = parsed["findings"].as_array().unwrap();
        assert_eq!(entries.len(), 2);
        let fps: Vec<&str> = entries
            .iter()
            .map(|e| e["fingerprint"].as_str().unwrap())
            .collect();
        assert!(fps.windows(2).all(|w| w[0] < w[1]));
        assert!(text.contains("accepted by owner"));
        assert!(fps.contains(&known.as_str()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_filters_suppressed_and_counts_rest() {
        // Arrange: two findings, one already accepted.
        let f1 = sample(1, "found api key");
        let f2 = sample(2, "found other");
        let sup = vec![SuppressedFinding {
            fingerprint: fingerprint_finding(&f1),
            reason: None,
        }];
        // Act
        let (kept, suppressed) = apply(vec![f1, f2], &sup);
        // Assert: the accepted finding is gone, the other stays, count is exact.
        assert_eq!(suppressed, 1);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].message, "found other");
    }

    fn secret(line: u32, message: &str) -> Finding {
        Finding {
            rule_id: SECRET_RULE.to_string(),
            ..sample(line, message)
        }
    }

    #[test]
    fn merge_and_save_never_records_secrets() {
        // Arrange: temp dir, one secret finding and one other finding.
        let dir = std::env::temp_dir().join(format!("furet-merge-sec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path: PathBuf = dir.join("furet-suppress.toml");
        let other = sample(2, "found other");
        let findings = vec![secret(1, "AKIA…[20 chars redacted]"), other.clone()];
        // Act
        merge_and_save(&dir, &findings).unwrap();
        // Assert: only the non-secret finding was recorded.
        let parsed: toml::Value = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let entries = parsed["findings"].as_array().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0]["fingerprint"].as_str(),
            Some(fingerprint_finding(&other).as_str())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_never_suppresses_secrets_and_counts_ignored_entries() {
        // Arrange: a hand-written entry matching a secret finding (a
        // same-prefix, same-length key yields the same redacted message).
        let leaked = secret(1, "AKIA…[20 chars redacted]");
        let sup = vec![SuppressedFinding {
            fingerprint: fingerprint_finding(&leaked),
            reason: Some("placeholder".to_string()),
        }];
        // Act
        let ignored = ignored_count(std::slice::from_ref(&leaked), &sup);
        let (kept, suppressed) = apply(vec![leaked], &sup);
        // Assert: the secret is kept and the entry is reported as ignored.
        assert_eq!(suppressed, 0);
        assert_eq!(kept.len(), 1);
        assert_eq!(ignored, 1);
    }

    #[test]
    fn stale_entries_reports_entries_matching_no_current_finding() {
        // Arrange: one current finding, one accepted entry for it, one
        // entry whose fingerprint matches nothing (stale).
        let f1 = sample(1, "found api key");
        let sup = vec![
            SuppressedFinding {
                fingerprint: fingerprint_finding(&f1),
                reason: None,
            },
            SuppressedFinding {
                fingerprint: "deadbeefdeadbeef".to_string(),
                reason: Some("old acceptance".to_string()),
            },
        ];
        // Act
        let stale = stale_entries(std::slice::from_ref(&f1), &sup);
        // Assert: only the unmatched entry is stale.
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0].fingerprint, "deadbeefdeadbeef");
    }
}
