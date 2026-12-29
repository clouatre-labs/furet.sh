// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! `furet review` subcommand: Layer 0 rules plus optional Layer 1 decision
//! model, acceptance tracking, and report rendering.

use clap::Args;
use furet_cli::decision::{self, DecisionAnswers, DecisionLayer};
use furet_cli::diff::{self, ChangedFile, DiffTarget, changed_files};
use furet_cli::findings::{Finding, Severity};
use furet_cli::policy::{self, Verdict};
use furet_cli::report::{Layer1Outcome, OutputFormat, Report, print_stdout};
use furet_cli::rules::registry;
use furet_cli::suppress;
use furet_cli::telemetry::{self, RunRow};
use std::path::{Path, PathBuf};

/// Arguments for the `review` subcommand.
#[derive(Debug, Args)]
pub(crate) struct ReviewArgs {
    /// Ref to review against --base (diffs BASE...REFERENCE); requires --base.
    #[arg(requires = "base")]
    pub(crate) reference: Option<String>,
    /// Base ref to diff against; alone, diffs base...HEAD (PR-style).
    #[arg(long)]
    pub(crate) base: Option<String>,
    /// Review staged changes instead of the working tree; conflicts with --base and REFERENCE.
    #[arg(long, default_value_t = false, conflicts_with_all = ["base", "reference"])]
    pub(crate) staged: bool,
    /// Lowest severity that fails the run (overrides [gate] fail_on in furet.toml).
    #[arg(long, value_enum)]
    pub(crate) fail_on: Option<Severity>,
    /// Output format.
    #[arg(long, value_enum, default_value = "text")]
    pub(crate) output: OutputFormat,
    /// Force Layer 0 only (skip the decision-model call).
    #[arg(long, default_value_t = false)]
    pub(crate) no_model: bool,
    /// Path to a policy file (default: repo-root furet.toml, else built-in defaults).
    #[arg(long)]
    pub(crate) policy: Option<PathBuf>,
    /// Merge the run's findings into furet-suppress.toml (acceptance tracking).
    #[arg(long, default_value_t = false)]
    pub(crate) record: bool,
    /// Disable furet-suppress.toml filtering for this run.
    #[arg(long, default_value_t = false)]
    pub(crate) no_suppress: bool,
}

/// Dispatch the `review` subcommand.
pub(crate) fn run(args: ReviewArgs) -> anyhow::Result<u8> {
    // Telemetry (issue #203): one best-effort JSONL row per run. The row is
    // stamped at run start, filled by the flow below as values become known,
    // and appended once the outcome exists. Appending is silent and cannot
    // alter the exit code, findings, stdout, or stderr.
    let mut row = RunRow::new(args.base.as_deref());
    let result = review(args, &mut row);
    row.exit_code = match &result {
        Ok(code) => *code,
        Err(_) => 2, // environment error surfaces as exit 2 via main
    };
    row.duration_ms = telemetry::duration_ms();
    telemetry::append_row(&row);
    result
}

/// Review flow: resolve the repo, apply Layer 0 rules, optionally Layer 1,
/// gate, render, and return the gate exit code while filling the telemetry row.
fn review(args: ReviewArgs, row: &mut RunRow) -> anyhow::Result<u8> {
    // Fail-closed targeting (issue #99): resolve the repo root once; a
    // failure here is an environment error (exit 2 via main), never a
    // findings verdict.
    let repo_root = diff::repo_root(Path::new("."))?;
    row.repo = telemetry::repo_slug(&repo_root);
    let target = diff_target(&args, row)?;
    row.head = telemetry::commit_id(&repo_root, args.reference.as_deref().unwrap_or("HEAD"));
    let (policy, notes) = policy::load(args.policy.as_deref(), &repo_root)?;
    for note in notes {
        eprintln!("{note}");
    }

    let (files, oids): (Vec<_>, Vec<_>) = changed_files(&repo_root, &target)?.into_iter().unzip();
    let findings = layer0_findings(&repo_root, &target, &files, &oids, &policy)?;

    // Acceptance tracking: filter out findings accepted in the repo-root
    // furet-suppress.toml, or record the current findings into it. A
    // missing file is a no-op; a corrupt one fails loudly (exit 2).
    let suppressions = if args.no_suppress {
        None
    } else {
        suppress::load(&repo_root)?
    };
    if args.record {
        let refused = findings
            .iter()
            .filter(|f| !suppress::is_suppressible(f))
            .count();
        if refused > 0 {
            eprintln!(
                "refusing to record {refused} {} finding(s) in furet-suppress.toml: secrets cannot be suppressed; remove the secret and rotate it",
                suppress::SECRET_RULE
            );
        }
        suppress::merge_and_save(&repo_root, &findings)?;
    }
    // Stale entries are reported by a whole-tree `furet scan` (issue #156):
    // review findings are diff-scoped, so staleness cannot be judged here.
    let (findings, suppressed) =
        suppress::apply_with_notices(findings, suppressions.as_deref(), false);

    let risk_area = decision::classify_risk_area(&files);
    let layer = decide(args.no_model, &files, &findings, risk_area);
    if args.output == OutputFormat::Text {
        print_stdout(&format!("{}\n", layer.header()));
    }
    // Record which decision layer ran for the telemetry row; the reason is
    // the skip cause or the failure warning (never credentials).
    match &layer {
        DecisionLayer::Active(_) => row.decision_layer = "on",
        DecisionLayer::Skipped(reason) => {
            row.decision_layer = "skipped";
            row.decision_layer_reason = Some((*reason).to_string());
        }
        DecisionLayer::Failed(warning) => {
            row.decision_layer = "failed";
            row.decision_layer_reason = Some(warning.clone());
        }
    }
    if let DecisionLayer::Failed(warning) = &layer {
        // A failed decision call is not a genuine skip: surface the
        // reason on stderr as well (issue #105).
        eprintln!("decision layer: failed ({warning})");
    }

    // Merge Layer 0 findings with deterministic risk_area and optional Layer 1 answers.
    let answers = layer.answers();
    // Per-finding telemetry (issue #257): one entry per finding with its
    // rule id and severity; the Layer 1 choice only when the decision
    // layer ran and produced one decision per finding (len-equality
    // guard). Skipped/failed layers leave every choice absent.
    row.findings_detail = findings
        .iter()
        .enumerate()
        .map(|(i, finding)| {
            let layer1 = match answers {
                Some(a) if a.finding_decisions.len() == findings.len() => {
                    match a.finding_decisions[i].choice {
                        decision::Choice::Keep => Some("keep"),
                        decision::Choice::Drop => Some("drop"),
                        decision::Choice::Escalate => Some("escalate"),
                    }
                }
                _ => None,
            };
            telemetry::FindingRow {
                rule: finding.rule_id.clone(),
                severity: finding.severity.as_str().to_string(),
                layer1,
            }
        })
        .collect();
    let verdict = policy.apply_gate(&findings, risk_area);
    // The run reached the gate: record its verdict and outcome class for
    // the telemetry row (issue #216). Pre-gate errors keep the defaults
    // (`none` / `environment`); only an in-flow argument rejection sets
    // `usage` on the way out.
    row.verdict = verdict.as_str();
    row.exit_class = "gate";
    let report = print_report(
        findings,
        &layer,
        risk_area,
        verdict,
        suppressed,
        args.output,
    )?;
    let fail_on = args.fail_on.unwrap_or(policy.fail_on);
    let severity_breach = report.findings.iter().any(|f| f.severity >= fail_on);
    row.fail_on = fail_on.as_str().to_string();
    row.findings = telemetry::findings_counts(&report.findings);
    Ok(gate_exit(verdict, severity_breach))
}

/// Check the ref arguments and pick the diff to review.
fn diff_target(args: &ReviewArgs, row: &mut RunRow) -> anyhow::Result<DiffTarget> {
    // `--base` values starting with '-' are rejected before git diff runs
    // so they cannot inject diff options.
    if let Some(b) = args.base.as_deref()
        && b.starts_with('-')
    {
        // In-flow usage rejection (issue #99): the arguments, not the
        // environment, are at fault; the row records the outcome class.
        row.exit_class = "usage";
        anyhow::bail!("--base must be a ref, not an option (got {b:?})");
    }
    // git reads an empty side of `...` as HEAD, so an unset CI variable would
    // diff HEAD against itself and pass every change (#304).
    for (name, value) in [("--base", &args.base), ("REFERENCE", &args.reference)] {
        if value.as_ref().is_some_and(|v| v.trim().is_empty()) {
            row.exit_class = "usage";
            anyhow::bail!("{name} must be a ref, not empty");
        }
    }
    Ok(if args.staged {
        DiffTarget::Staged
    } else if let Some(base) = args.base.clone() {
        // `--base <b>` alone reviews the branch against its merge base
        // with HEAD: the three-dot PR diff the README documents.
        DiffTarget::Range {
            base,
            reference: args.reference.clone().unwrap_or_else(|| "HEAD".to_string()),
        }
    } else {
        DiffTarget::WorkingTree
    })
}

/// Run the deterministic rules over the changed files.
fn layer0_findings(
    repo_root: &Path,
    target: &DiffTarget,
    files: &[ChangedFile],
    oids: &[String],
    policy: &policy::Policy,
) -> anyhow::Result<Vec<Finding>> {
    let mut contents = diff::Contents::open(repo_root, target)?;

    // Apply path-applicable rules to the full content of each changed
    // file, but report findings only on added lines (issue #102): a
    // defect on an untouched context line is pre-existing, not introduced
    // by this diff. Unreadable files contribute path-only checks.
    let rules = registry();
    let mut findings: Vec<Finding> = Vec::new();
    for (f, oid) in files.iter().zip(oids) {
        let ranges = f.added_ranges();
        // Files whose diff carries no hunks at all (pure renames, mode-only
        // or binary changes) are reviewed in full (issue #105): there is
        // no added-range evidence to narrow to, so fail closed instead of
        // dropping every finding. Deletion-only edits keep hunks (with zero
        // added lines) and stay line-scoped, so pre-existing issues on
        // untouched lines are not resurrected.
        let unscoped = f.hunks.is_empty();
        let content = contents.read(&f.path, oid)?;
        for r in rules
            .iter()
            .filter(|r| r.applies(&f.path) && r.applies_to_change(&content, f))
        {
            // Whole-file rules (hygiene/*, wf/missing-permission,
            // wf/pull-request-target) are exempt from the added-lines
            // filter (issue #105): they fire on any part of a changed file.
            let whole_file = r.whole_file();
            findings.extend(
                r.check(&f.path, &content, policy)
                    .into_iter()
                    .filter(|finding| {
                        whole_file
                            || unscoped
                            || ranges
                                .iter()
                                .any(|&(start, end)| finding.line >= start && finding.line <= end)
                    }),
            );
            // Diff-mode removal evidence (wf/removed-permissions): the
            // parsed ChangedFile is passed as-is; `removed_lines` stays
            // internal to rule invocation and never enters any payload.
            findings.extend(r.check_diff(&f.path, &content, std::slice::from_ref(f)));
        }
    }
    Ok(findings)
}

/// Run Layer 1 on the findings, or record why it was skipped or failed.
fn decide(
    no_model: bool,
    files: &[ChangedFile],
    findings: &[Finding],
    risk_area: decision::RiskArea,
) -> DecisionLayer {
    // Layer 1: one Clef 2 call; missing keys or a failed call degrade to
    // Layer 0 only (SPEC §8.4). Never fatal, no retries. Skipped entirely
    // when acceptance tracking left no findings to decide on.
    if no_model {
        DecisionLayer::Skipped("--no-model")
    } else if findings.is_empty() {
        DecisionLayer::Skipped("no findings")
    } else {
        match decision::credentials() {
            None => DecisionLayer::Skipped("no key"),
            Some(creds) => {
                let state = decision::build_state(files, findings, risk_area);
                let questions = decision::build_questions(findings);
                match decision::call(&creds, &state, &questions) {
                    Ok(answers) => DecisionLayer::Active(answers),
                    Err(warning) => DecisionLayer::Failed(warning),
                }
            }
        }
    }
}

/// Build the report, print it in the requested format, and return it.
fn print_report(
    findings: Vec<Finding>,
    layer: &DecisionLayer,
    risk_area: decision::RiskArea,
    verdict: Verdict,
    suppressed: usize,
    output: OutputFormat,
) -> anyhow::Result<Report> {
    let answers = layer.answers();
    let report = Report {
        layer: Some(if answers.is_some() {
            "decision"
        } else {
            "deterministic"
        }),
        verdict: Some(verdict),
        risk_area: Some(risk_area),
        needs_human: answers.map(|a| a.needs_human),
        input_tokens: answers.and_then(|a| a.input_tokens),
        min_margin: answers.and_then(min_finding_margin),
        suppressed: (suppressed > 0).then_some(suppressed),
        layer1: Some(Layer1Outcome {
            status: layer.status(),
        }),
        ..Report::new(findings)
    };
    match output {
        OutputFormat::Text => {
            print_stdout(&report.render_text());
            if let Some(answers) = answers {
                let line = policy::decision_line(risk_area, answers, verdict);
                print_stdout(&format!("{line}\n"));
            }
        }
        // Review JSON keeps the key-sorted layout of `serde_json::Value`.
        OutputFormat::Json => print_stdout(&format!(
            "{}\n",
            serde_json::to_string_pretty(&serde_json::to_value(&report)?)?
        )),
        OutputFormat::Sarif => print_stdout(&format!("{}\n", report.render_sarif()?)),
    }
    Ok(report)
}

/// Minimum margin across finding decisions; `None` when none recorded.
fn min_finding_margin(answers: &DecisionAnswers) -> Option<f64> {
    let min = answers
        .finding_decisions
        .iter()
        .filter_map(|d| d.margin)
        .fold(f64::INFINITY, f64::min);
    min.is_finite().then_some(min)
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
    use super::gate_exit;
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
}
