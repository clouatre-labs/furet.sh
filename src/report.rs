// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Report envelope and text/JSON/SARIF renderers.

use crate::findings::{Finding, Severity};
use serde::Serialize;
use std::collections::BTreeMap;

/// Output format for CLI reports (`review` and `scan`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutputFormat {
    #[default]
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
    pub layer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub risk_area: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub needs_human: Option<f64>,
    pub findings: Vec<Finding>,
    pub summary: Summary,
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
            summary: Summary {
                total: findings.len(),
                by_severity,
            },
            findings,
        }
    }

    /// Attach review-gate metadata (`layer`, `verdict`, `risk_area`, and optional `needs_human` score).
    pub fn with_gate_metadata(
        mut self,
        layer: &str,
        verdict: &str,
        risk_area: &str,
        needs_human: Option<f64>,
    ) -> Self {
        self.layer = Some(layer.to_string());
        self.verdict = Some(verdict.to_string());
        self.risk_area = Some(risk_area.to_string());
        self.needs_human = needs_human;
        self
    }

    /// Human-readable text rendering.
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        for f in &self.findings {
            out.push_str(&format!(
                "{}  {}  {}:{}\n",
                f.severity, f.rule_id, f.file, f.line
            ));
            out.push_str(&format!("  {}\n", f.message));
            out.push_str(&format!("  fix: {}\n", f.remediation));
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

    /// Minimal SARIF 2.1.0 rendering (no Layer 1 outcome metadata).
    pub fn render_sarif(&self) -> anyhow::Result<String> {
        self.render_sarif_with_layer(None, 0)
    }

    /// SARIF 2.1.0 with the Layer 1 outcome attached to the run's property
    /// bag (issue #101): gate outcome stays out of SARIF `results` and is
    /// surfaced as machine-readable run properties only.
    pub fn render_sarif_with_layer(
        &self,
        layer1_status: Option<&str>,
        rejected_drops: usize,
    ) -> anyhow::Result<String> {
        self.render_sarif_with_outcome(layer1_status, rejected_drops, 0)
    }

    /// SARIF 2.1.0 with the Layer 1 outcome plus the acceptance-tracking
    /// count (issue #168): `suppressed` joins the run properties when > 0,
    /// mirroring the JSON report's top-level `suppressed` field.
    pub fn render_sarif_with_outcome(
        &self,
        layer1_status: Option<&str>,
        rejected_drops: usize,
        suppressed: usize,
    ) -> anyhow::Result<String> {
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
        if let Some(status) = layer1_status {
            run_properties.insert(
                "layer1Status".to_string(),
                serde_json::Value::String(status.to_string()),
            );
            run_properties.insert(
                "rejectedDrops".to_string(),
                serde_json::json!(rejected_drops),
            );
        }
        if suppressed > 0 {
            run_properties.insert("suppressed".to_string(), serde_json::json!(suppressed));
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
    use super::Report;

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
        let report = Report::new(Vec::new()).with_gate_metadata(
            "decision",
            "request_changes",
            "money",
            Some(0.42),
        );
        let json: serde_json::Value = serde_json::from_str(&report.render_json().unwrap()).unwrap();
        assert_eq!(json["layer"], "decision");
        assert_eq!(json["verdict"], "request_changes");
        assert_eq!(json["risk_area"], "money");
        assert_eq!(json["needs_human"], 0.42);
    }

    #[test]
    fn sarif_run_properties_carry_suppressed_count() {
        // Arrange
        let report = Report::new(Vec::new());
        // Act
        let sarif: serde_json::Value = serde_json::from_str(
            &report
                .render_sarif_with_outcome(Some("skipped"), 0, 2)
                .unwrap(),
        )
        .unwrap();
        // Assert: count sits beside the Layer 1 outcome.
        let props = &sarif["runs"][0]["properties"];
        assert_eq!(props["suppressed"], 2);
        assert_eq!(props["layer1Status"], "skipped");
    }

    #[test]
    fn sarif_omits_suppressed_when_zero() {
        // Arrange
        let report = Report::new(Vec::new());
        // Act
        let sarif: serde_json::Value = serde_json::from_str(
            &report
                .render_sarif_with_outcome(Some("skipped"), 0, 0)
                .unwrap(),
        )
        .unwrap();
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
