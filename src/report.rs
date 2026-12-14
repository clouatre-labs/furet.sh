// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Report envelope and text/JSON/SARIF renderers.

use crate::findings::{Finding, Severity};
use serde::Serialize;
use std::collections::BTreeMap;

/// Top-level report envelope tagged with its schema version.
#[derive(Debug, Serialize)]
pub struct Report {
    pub schema: &'static str,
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
            summary: Summary {
                total: findings.len(),
                by_severity,
            },
            findings,
        }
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
