// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! `furet review` subcommand implementation.

use crate::SeverityArg;
use furet_cli::decision::{self, DecisionLayer};
use furet_cli::diff::{self, DiffTarget, changed_files};
use furet_cli::findings::{Finding, Severity};
use furet_cli::policy::{self, Verdict};
use furet_cli::report::{OutputFormat, Report};
use furet_cli::rules::registry;
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Instant;

/// Arguments for a review run, grouped to keep the entry point readable.
pub(crate) struct ReviewArgs {
    pub(crate) reference: Option<String>,
    pub(crate) base: Option<String>,
    pub(crate) staged: bool,
    pub(crate) fail_on: Option<SeverityArg>,
    pub(crate) output: OutputFormat,
    pub(crate) no_model: bool,
    pub(crate) policy_path: Option<std::path::PathBuf>,
    pub(crate) verbose: bool,
}

pub(crate) fn review(args: ReviewArgs) -> anyhow::Result<u8> {
    let ReviewArgs {
        reference,
        base,
        staged,
        fail_on,
        output,
        no_model,
        policy_path,
        verbose,
    } = args;
    let (policy, notes) = policy::load(policy_path.as_deref())?;
    for note in notes {
        eprintln!("{note}");
    }

    let target = if staged {
        DiffTarget::Staged
    } else if let (Some(b), Some(r)) = (base.clone(), reference.clone()) {
        DiffTarget::Range {
            base: b,
            reference: r,
        }
    } else if let Some(b) = base.clone() {
        // `--base <b>` alone reviews the branch against its merge base
        // with HEAD: the three-dot PR diff the README documents.
        DiffTarget::Range {
            base: b,
            reference: "HEAD".to_string(),
        }
    } else {
        DiffTarget::WorkingTree
    };
    let files = changed_files(Path::new("."), &target)?;

    // Apply path-applicable rules to the full content of each changed
    // file; unreadable or binary files contribute path-only checks.
    let rules = registry();
    let ctx = furet_cli::rules::load_context(Path::new("."));
    let mut findings: Vec<Finding> = Vec::new();
    let mut rules_ms: BTreeMap<String, f64> = BTreeMap::new();
    let started = Instant::now();
    for f in &files {
        let content = diff::file_content(Path::new("."), &target, &f.path).unwrap_or_default();
        for r in rules.iter().filter(|r| r.applies(&f.path)) {
            let rule_start = Instant::now();
            let found = r.check_with(&f.path, &content, &ctx);
            *rules_ms.entry(r.meta().id.to_string()).or_default() +=
                rule_start.elapsed().as_secs_f64() * 1000.0;
            findings.extend(found);
        }
    }
    let duration_ms = started.elapsed().as_secs_f64() * 1000.0;
    if verbose {
        eprintln!(
            "review: {} rule(s), {} file(s), {:.1} ms",
            rules.len(),
            files.len(),
            duration_ms
        );
    }

    // Layer 1: one Clef 2 call; missing keys or a failed call degrade to
    // Layer 0 only (SPEC §8.4). Never fatal, no retries.
    let layer: DecisionLayer = if no_model {
        DecisionLayer::Skipped
    } else {
        match decision::credentials() {
            None => DecisionLayer::Skipped,
            Some(creds) => {
                let state = decision::build_state(&files, &findings);
                let questions = decision::build_questions(&findings);
                match decision::call(&creds, &state, &questions) {
                    Ok(answers) => DecisionLayer::Active(answers),
                    Err(warning) => DecisionLayer::Failed(warning),
                }
            }
        }
    };
    if output == OutputFormat::Text {
        println!("{}", layer.header());
    }

    // Merge Layer 0 findings with deterministic risk_area and optional Layer 1 answers.
    let risk_area = decision::classify_risk_area(&files);
    let verdict = policy.apply_gate(&mut findings, risk_area, layer.answers());

    let layer_name = if layer.answers().is_some() {
        "decision"
    } else {
        "deterministic"
    };
    let report = Report::new(findings)
        .with_gate_metadata(
            layer_name,
            verdict.as_str(),
            risk_area.as_str(),
            layer.answers().map(|a| a.needs_human),
        )
        .with_timing(duration_ms, rules_ms);
    let text_report = report.render_text();
    match output {
        OutputFormat::Text => print!("{text_report}"),
        OutputFormat::Json => println!("{}", report.render_json()?),
        OutputFormat::Sarif => println!("{}", report.render_sarif()?),
    }
    if output == OutputFormat::Text
        && let Some(answers) = layer.answers()
    {
        println!("{}", policy.decision_line(risk_area, answers, verdict));
    }
    let fail_threshold = effective_fail_on(fail_on.map(Severity::from), policy.fail_on);
    let severity_breach = report.findings.iter().any(|f| f.severity >= fail_threshold);
    Ok(gate_exit(verdict, severity_breach))
}

/// Effective `--fail-on` threshold: an explicit CLI flag overrides
/// `policy.fail_on`; otherwise the policy default applies.
fn effective_fail_on(cli: Option<Severity>, policy: Severity) -> Severity {
    cli.unwrap_or(policy)
}

/// Gate exit code: a findings-severity breach, a `NeedsHuman` verdict, or a
/// `RequestChanges` verdict all fail CI (exit 1). Only a clean approve exits 0.
fn gate_exit(verdict: Verdict, severity_breach: bool) -> u8 {
    if severity_breach || matches!(verdict, Verdict::NeedsHuman | Verdict::RequestChanges) {
        1
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::{effective_fail_on, gate_exit};
    use furet_cli::findings::Severity;
    use furet_cli::policy::Verdict;

    #[test]
    fn needs_human_verdict_exits_one() {
        assert_eq!(gate_exit(Verdict::NeedsHuman, false), 1);
    }

    #[test]
    fn request_changes_verdict_exits_one() {
        assert_eq!(gate_exit(Verdict::RequestChanges, false), 1);
        assert_eq!(gate_exit(Verdict::RequestChanges, true), 1);
    }

    #[test]
    fn severity_breach_exits_one_and_approve_exits_zero() {
        assert_eq!(gate_exit(Verdict::Approve, true), 1);
        assert_eq!(gate_exit(Verdict::Approve, false), 0);
    }

    #[test]
    fn effective_fail_on_cli_overrides_policy_default() {
        // Arrange: default policy requires Issue, CLI requests Warning.
        let cli = Some(Severity::Warning);
        let policy = Severity::Issue;
        // Act
        let effective = effective_fail_on(cli, policy);
        // Assert
        assert_eq!(effective, Severity::Warning);
    }

    #[test]
    fn effective_fail_on_falls_back_to_policy_when_omitted() {
        // Arrange: no CLI flag, policy requires Issue.
        let cli = None;
        let policy = Severity::Issue;
        // Act
        let effective = effective_fail_on(cli, policy);
        // Assert
        assert_eq!(effective, Severity::Issue);
    }
}
