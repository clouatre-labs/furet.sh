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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timing: Option<Timing>,
    pub summary: Summary,
}

/// Optional per-rule and total wall-clock timing (milliseconds).
#[derive(Debug, Serialize)]
pub struct Timing {
    pub duration_ms: f64,
    pub rules_ms: BTreeMap<String, f64>,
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
            timing: None,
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

    /// Attach per-rule and total wall-clock timing (JSON only; text/SARIF unchanged).
    pub fn with_timing(mut self, duration_ms: f64, rules_ms: BTreeMap<String, f64>) -> Self {
        self.timing = Some(Timing {
            duration_ms,
            rules_ms,
        });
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

    /// Minimal SARIF 2.1.0 rendering.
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
        let sarif = serde_json::json!({
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": { "driver": { "name": "furet", "rules": rules } },
                "results": results,
            }],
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
    use std::collections::BTreeMap;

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
    fn report_with_timing_serializes_fields_in_json_and_omits_when_absent() {
        let mut rules_ms = BTreeMap::new();
        rules_ms.insert("sec/hardcoded-secret".to_string(), 1.5);
        let report = Report::new(Vec::new()).with_timing(3.0, rules_ms);
        let json: serde_json::Value = serde_json::from_str(&report.render_json().unwrap()).unwrap();
        assert_eq!(json["timing"]["duration_ms"], 3.0);
        assert_eq!(json["timing"]["rules_ms"]["sec/hardcoded-secret"], 1.5);
        assert!(json.get("timing").is_some());
        let bare: serde_json::Value =
            serde_json::from_str(&Report::new(Vec::new()).render_json().unwrap()).unwrap();
        assert!(bare.get("timing").is_none());
    }
}
