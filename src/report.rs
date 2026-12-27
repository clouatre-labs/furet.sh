// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Report envelope and text/JSON/SARIF renderers.

use crate::decision::RiskArea;
use crate::findings::{Finding, Severity};
use crate::policy::Verdict;
use serde::Serialize;
use std::collections::BTreeMap;

/// Output format for CLI reports (`review` and `scan`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum OutputFormat {
    Text,
    Json,
    Sarif,
}

/// Write report text to stdout. A closed pipe (the consumer ended early,
/// e.g. `furet review | head`) exits cleanly with code 0 — never a panic
/// with exit 101 (issue #105); std-only handling, no signal handlers.
/// Any other write error is an environment error (exit 2).
pub fn print_stdout(text: &str) {
    use std::io::Write;
    let mut out = std::io::stdout();
    let result = out.write_all(text.as_bytes()).and_then(|()| out.flush());
    if let Err(err) = result {
        if err.kind() == std::io::ErrorKind::BrokenPipe {
            std::process::exit(0);
        }
        eprintln!("error: failed to write report: {err}");
        std::process::exit(2);
    }
}

/// Top-level report envelope tagged with its schema version.
#[derive(Debug, Serialize)]
pub struct Report {
    pub schema: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub layer: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<Verdict>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub risk_area: Option<RiskArea>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub needs_human: Option<f64>,
    /// Findings filtered by `furet-suppress.toml` (issue #168); `review`
    /// sets it only when non-zero.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suppressed: Option<usize>,
    /// Layer 1 outcome (issue #101); set by `review` only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub layer1: Option<Layer1Outcome>,
    pub findings: Vec<Finding>,
    pub summary: Summary,
}

/// Whether the decision layer ran, failed, or was skipped, and how many
/// `drop` decisions the severity floor rejected (issue #101).
#[derive(Debug, Serialize)]
pub struct Layer1Outcome {
    pub status: &'static str,
    pub rejected_drops: usize,
}

#[derive(Debug, Serialize)]
pub struct Summary {
    pub total: usize,
    pub by_severity: BTreeMap<String, usize>,
}

impl Report {
    pub fn new(findings: Vec<Finding>) -> Self {
        let mut by_severity: BTreeMap<String, usize> = BTreeMap::new();
        for f in &findings {
            *by_severity
                .entry(f.severity.as_str().to_string())
                .or_default() += 1;
        }
        Self {
            schema: "furet.report/v1",
            layer: None,
            verdict: None,
            risk_area: None,
            needs_human: None,
            suppressed: None,
            layer1: None,
            summary: Summary {
                total: findings.len(),
                by_severity,
            },
            findings,
        }
    }

    /// Human-readable text rendering.
    ///
    /// Message and fix lines word-wrap at the terminal width (80 when stdout
    /// is not a tty), so no line ever breaks mid-word; continuation lines
    /// hang under the text they continue.
    pub fn render_text(&self) -> String {
        let width = textwrap::termwidth();
        let mut out = String::new();
        for f in &self.findings {
            out.push_str(&format!(
                "{}  {}  {}:{}\n",
                f.severity, f.rule_id, f.file, f.line
            ));
            out.push_str(&textwrap::fill(
                &f.message,
                textwrap::Options::new(width)
                    .initial_indent("  ")
                    .subsequent_indent("  "),
            ));
            out.push('\n');
            out.push_str(&textwrap::fill(
                &f.remediation,
                textwrap::Options::new(width)
                    .initial_indent("  fix: ")
                    .subsequent_indent("      "),
            ));
            out.push('\n');
        }
        out.push_str(&format!(
            "\n{} finding(s): {}\n",
            self.summary.total,
            self.summary
                .by_severity
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
        out
    }

    /// JSON rendering tagged `furet.report/v1`.
    pub fn render_json(&self) -> anyhow::Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// SARIF 2.1.0 rendering. The Layer 1 outcome and the suppressed count
    /// join the run's property bag only (issues #101, #168), never `results`.
    pub fn render_sarif(&self) -> anyhow::Result<String> {
        use crate::rules::registry;

        let rules: Vec<serde_json::Value> = registry()
            .iter()
            .map(|r| {
                let m = r.meta();
                serde_json::json!({
                    "id": m.id,
                    "shortDescription": { "text": m.description },
                    "helpUri": m.authority,
                })
            })
            .collect();
        let results: Vec<serde_json::Value> = self
            .findings
            .iter()
            .map(|f| {
                serde_json::json!({
                    "ruleId": f.rule_id,
                    "level": sarif_level(f.severity),
                    "message": { "text": f.message },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": f.file },
                            "region": { "startLine": f.line },
                        }
                    }],
                })
            })
            .collect();
        let mut run_properties = serde_json::Map::new();
        if let Some(outcome) = &self.layer1 {
            run_properties.insert("layer1Status".into(), outcome.status.into());
            run_properties.insert("rejectedDrops".into(), outcome.rejected_drops.into());
        }
        if let Some(suppressed) = self.suppressed {
            run_properties.insert("suppressed".into(), suppressed.into());
        }
        let mut run = serde_json::json!({
            "tool": {
                "driver": {
                    "name": "furet",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/clouatre-labs/furet.sh",
                    "rules": rules,
                }
            },
            "results": results,
        });
        if !run_properties.is_empty() {
            run["properties"] = serde_json::Value::Object(run_properties);
        }
        let sarif = serde_json::json!({
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [run],
        });
        Ok(serde_json::to_string_pretty(&sarif)?)
    }
}

fn sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Issue => "error",
        Severity::Warning => "warning",
        Severity::Info | Severity::Suggestion => "note",
    }
}

#[cfg(test)]
mod tests {
    use super::{Layer1Outcome, Report};
    use crate::decision::RiskArea;
    use crate::policy::Verdict;

    /// A review-shaped report: Layer 1 skipped, `suppressed` findings filtered.
    fn review_report(suppressed: Option<usize>) -> Report {
        Report {
            suppressed,
            layer1: Some(Layer1Outcome {
                status: "skipped",
                rejected_drops: 0,
            }),
            ..Report::new(Vec::new())
        }
    }

    #[test]
    fn report_new_omits_optional_gate_fields_in_json() {
        let report = Report::new(Vec::new());
        let json: serde_json::Value = serde_json::from_str(&report.render_json().unwrap()).unwrap();
        assert_eq!(json["schema"], "furet.report/v1");
        assert!(json.get("layer").is_none());
        assert!(json.get("verdict").is_none());
        assert!(json.get("risk_area").is_none());
        assert!(json.get("needs_human").is_none());
    }

    #[test]
    fn report_with_gate_metadata_serializes_fields_in_json() {
        let report = Report {
            layer: Some("decision"),
            verdict: Some(Verdict::RequestChanges),
            risk_area: Some(RiskArea::Money),
            needs_human: Some(0.42),
            ..Report::new(Vec::new())
        };
        let json: serde_json::Value = serde_json::from_str(&report.render_json().unwrap()).unwrap();
        assert_eq!(json["layer"], "decision");
        assert_eq!(json["verdict"], "request_changes");
        assert_eq!(json["risk_area"], "money");
        assert_eq!(json["needs_human"], 0.42);
    }

    /// Text output word-wraps the message at word boundaries with a hanging
    /// indent, so normal sentences never break mid-word (issue #324).
    #[test]
    fn text_output_wraps_message_at_word_boundaries() {
        // Arrange: a finding whose message exceeds the width, as in the demo.
        let long = "workflow runs `gh` commands implying write scopes but declares no permissions block granting them; the GITHUB_TOKEN falls back to the default (often too broad) policy".to_string();
        let report = Report::new(vec![crate::findings::Finding {
            rule_id: "wf/missing-permission".to_string(),
            severity: crate::findings::Severity::Issue,
            confidence: crate::findings::Confidence::High,
            file: ".github/workflows/release.yml".to_string(),
            line: 9,
            message: long,
            remediation: "see the linked authority".to_string(),
            authority: "https://example.invalid".to_string(),
            origin: crate::findings::Origin::Rule,
        }]);
        // Act
        let text = report.render_text();
        // Assert: the 80-column non-tty wrap breaks only at word boundaries;
        // this first line matches the captured CLI output exactly.
        let message_lines: Vec<&str> = text
            .lines()
            .skip(1)
            .take_while(|l| !l.starts_with("  fix:"))
            .collect();
        assert_eq!(
            message_lines[0],
            "  workflow runs `gh` commands implying write scopes but declares no permissions"
        );
        assert!(message_lines.len() > 1);
        for line in &message_lines {
            assert!(line.chars().count() <= textwrap::termwidth());
            assert!(line.starts_with("  "));
        }
    }

    /// A single token longer than the whole width cannot wrap at a word
    /// boundary; it is split across in-width lines instead of overflowing.
    #[test]
    fn text_output_splits_words_longer_than_the_width() {
        // Arrange: one 100-character word with no spaces.
        let token = "a".repeat(100);
        let report = Report::new(vec![crate::findings::Finding {
            rule_id: "hygiene/oversize-file".to_string(),
            severity: crate::findings::Severity::Info,
            confidence: crate::findings::Confidence::High,
            file: "src/generated.rs".to_string(),
            line: 1,
            message: token.clone(),
            remediation: "split the file".to_string(),
            authority: "https://example.invalid".to_string(),
            origin: crate::findings::Origin::Rule,
        }]);
        // Act
        let text = report.render_text();
        // Assert: the token is split into in-width lines, each hanging under
        // the two-space indent: a full first line, then the remainder.
        let width = textwrap::termwidth();
        let message_lines: Vec<&str> = text
            .lines()
            .skip(1)
            .take_while(|l| !l.starts_with("  fix:"))
            .collect();
        assert_eq!(
            message_lines,
            vec![
                format!("  {}", "a".repeat(width - 2)),
                format!("  {}", "a".repeat(token.len() - (width - 2))),
            ]
        );
    }

    #[test]
    fn sarif_run_properties_carry_suppressed_count() {
        // Arrange
        let report = review_report(Some(2));
        // Act
        let sarif: serde_json::Value =
            serde_json::from_str(&report.render_sarif().unwrap()).unwrap();
        // Assert: count sits beside the Layer 1 outcome.
        let props = &sarif["runs"][0]["properties"];
        assert_eq!(props["suppressed"], 2);
        assert_eq!(props["layer1Status"], "skipped");
    }

    #[test]
    fn sarif_omits_suppressed_when_unset() {
        // Arrange
        let report = review_report(None);
        // Act
        let sarif: serde_json::Value =
            serde_json::from_str(&report.render_sarif().unwrap()).unwrap();
        // Assert: absent, like the JSON report's `suppressed` field.
        assert!(sarif["runs"][0]["properties"].get("suppressed").is_none());
    }

    #[test]
    fn sarif_driver_carries_version_and_information_uri() {
        let report = Report::new(Vec::new());
        let sarif: serde_json::Value =
            serde_json::from_str(&report.render_sarif().unwrap()).unwrap();
        let driver = &sarif["runs"][0]["tool"]["driver"];
        assert_eq!(driver["name"], "furet");
        assert_eq!(driver["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(
            driver["informationUri"],
            "https://github.com/clouatre-labs/furet.sh"
        );
    }
}
