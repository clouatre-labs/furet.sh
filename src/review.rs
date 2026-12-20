// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! `furet review` subcommand: Layer 0 rules plus optional Layer 1 decision
//! model, acceptance tracking, and report rendering.

use clap::{Args, ValueEnum};
use furet_cli::decision::{self, DecisionLayer};
use furet_cli::diff::{self, DiffTarget, changed_files};
use furet_cli::findings::{Finding, Severity};
use furet_cli::policy::{self, Verdict};
use furet_cli::report::{OutputFormat, Report, print_stdout};
use furet_cli::rules::registry;
use furet_cli::suppress;
use std::path::PathBuf;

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
    /// Lowest severity that fails the run (overrides policy.fail_on).
    #[arg(long, value_enum)]
    pub(crate) fail_on: Option<SeverityArg>,
    /// Output format.
    #[arg(long, value_enum, default_value = "text")]
    pub(crate) output: OutputFormatArg,
    /// Force Layer 0 only (skip the decision-model call).
    #[arg(long, default_value_t = false)]
    pub(crate) no_model: bool,
    /// Path to a policy file (furet.toml).
    #[arg(long)]
    pub(crate) policy: Option<PathBuf>,
    /// Merge the run's findings into furet-suppress.toml (acceptance tracking).
    #[arg(long, default_value_t = false)]
    pub(crate) record: bool,
    /// Disable furet-suppress.toml filtering for this run.
    #[arg(long, default_value_t = false)]
    pub(crate) no_suppress: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum SeverityArg {
    Info,
    Suggestion,
    Warning,
    Issue,
}

impl From<SeverityArg> for Severity {
    fn from(s: SeverityArg) -> Self {
        match s {
            SeverityArg::Info => Severity::Info,
            SeverityArg::Suggestion => Severity::Suggestion,
            SeverityArg::Warning => Severity::Warning,
            SeverityArg::Issue => Severity::Issue,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum OutputFormatArg {
    Text,
    Json,
    Sarif,
}

impl From<OutputFormatArg> for OutputFormat {
    fn from(o: OutputFormatArg) -> Self {
        match o {
            OutputFormatArg::Text => OutputFormat::Text,
            OutputFormatArg::Json => OutputFormat::Json,
            OutputFormatArg::Sarif => OutputFormat::Sarif,
        }
    }
}

/// Dispatch the `review` subcommand.
pub(crate) fn run(
    ReviewArgs {
        reference,
        base,
        staged,
        fail_on,
        output,
        no_model,
        policy,
        record,
        no_suppress,
    }: ReviewArgs,
) -> anyhow::Result<u8> {
    review(
        reference,
        base,
        staged,
        policy,
        ReviewFlags {
            fail_on,
            output: output.into(),
            no_model,
            record,
            no_suppress,
        },
    )
}

/// Bundled `review` flags; keeps the function signature small.
#[derive(Debug, Default, Clone, Copy)]
struct ReviewFlags {
    fail_on: Option<SeverityArg>,
    output: OutputFormat,
    no_model: bool,
    record: bool,
    no_suppress: bool,
}

fn review(
    reference: Option<String>,
    base: Option<String>,
    staged: bool,
    policy_path: Option<PathBuf>,
    flags: ReviewFlags,
) -> anyhow::Result<u8> {
    // Fail-closed targeting (issue #99): resolve the repo root once; a
    // failure here is an environment error (exit 2 via main), never a
    // findings verdict. `--base` values starting with '-' are rejected
    // before any git invocation so they cannot inject diff options.
    let repo_root = diff::repo_root()?;
    if let Some(b) = base.as_deref()
        && b.starts_with('-')
    {
        anyhow::bail!("--base must be a ref, not an option (got {b:?})");
    }
    let (policy, notes) = policy::load(policy_path.as_deref(), &repo_root)?;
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
    let files = changed_files(&repo_root, &target)?;

    // Apply path-applicable rules to the full content of each changed
    // file, but report findings only on added lines (issue #102): a
    // defect on an untouched context line is pre-existing, not introduced
    // by this diff. Unreadable or binary files contribute path-only checks.
    let rules = registry();
    let ctx = furet_cli::rules::load_context(&repo_root);
    let mut findings: Vec<Finding> = Vec::new();
    for f in &files {
        let ranges = f.added_ranges();
        // Files whose diff carries no hunks at all (pure renames, mode-only
        // or binary changes) are reviewed in full (issue #105): there is
        // no added-range evidence to narrow to, so fail closed instead of
        // dropping every finding. Deletion-only edits keep hunks (with zero
        // added lines) and stay line-scoped, so pre-existing issues on
        // untouched lines are not resurrected.
        let unscoped = f.hunks.is_empty();
        let content = diff::file_content(&repo_root, &target, &f.path).unwrap_or_default();
        for r in rules.iter().filter(|r| r.applies(&f.path)) {
            // Whole-file rules (hygiene) are exempt from the added-lines
            // filter (issue #105): their findings anchor at line 1 and
            // fire whenever the file is part of the diff.
            let whole_file = r.whole_file();
            findings.extend(
                r.check_with(&f.path, &content, &ctx)
                    .into_iter()
                    .filter(|finding| {
                        whole_file
                            || unscoped
                            || ranges
                                .iter()
                                .any(|&(start, end)| finding.line >= start && finding.line <= end)
                    }),
            );
        }
    }

    // Acceptance tracking: filter out findings accepted in the repo-root
    // furet-suppress.toml, or record the current findings into it. A
    // missing file is a no-op; a corrupt one fails loudly (exit 2).
    let suppressions = if flags.no_suppress {
        None
    } else {
        suppress::load(&repo_root)?
    };
    if flags.record {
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
        suppress::merge_and_save(&repo_root.join("furet-suppress.toml"), &findings)?;
    }
    // Stale entries are reported by a whole-tree `furet scan` (issue #156):
    // review findings are diff-scoped, so staleness cannot be judged here.
    let (mut findings, suppressed) = match &suppressions {
        Some(list) => {
            let ignored = suppress::ignored_count(&findings, list);
            if ignored > 0 {
                eprintln!(
                    "ignored {ignored} suppression(s) in furet-suppress.toml for {}: secrets cannot be suppressed; remove the secret and rotate it",
                    suppress::SECRET_RULE
                );
            }
            suppress::apply(findings, list)
        }
        None => (findings, 0),
    };
    if suppressed > 0 {
        eprintln!("{suppressed} finding(s) suppressed (furet-suppress.toml)");
    }

    // Layer 1: one Clef 2 call; missing keys or a failed call degrade to
    // Layer 0 only (SPEC §8.4). Never fatal, no retries. Skipped entirely
    // when acceptance tracking left no findings to decide on.
    let layer: DecisionLayer = if flags.no_model || findings.is_empty() {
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
    if flags.output == OutputFormat::Text {
        print_stdout(&format!("{}\n", layer.header()));
    }
    if let DecisionLayer::Failed(warning) = &layer {
        // A failed decision call is not a genuine skip: surface the
        // reason on stderr as well (issue #105).
        eprintln!("decision layer: failed ({warning})");
    }

    // Merge Layer 0 findings with deterministic risk_area and optional Layer 1 answers.
    let risk_area = decision::classify_risk_area(&files);
    let (verdict, rejected_drops) =
        policy.apply_gate_with_outcome(&mut findings, risk_area, layer.answers());
    let layer1 = layer1_outcome(&layer, rejected_drops);

    let layer_name = if layer.answers().is_some() {
        "decision"
    } else {
        "deterministic"
    };
    let report = Report::new(findings).with_gate_metadata(
        layer_name,
        verdict.as_str(),
        risk_area.as_str(),
        layer.answers().map(|a| a.needs_human),
    );
    let text_report = report.render_text();
    match flags.output {
        OutputFormat::Text => print_stdout(&text_report),
        OutputFormat::Json => {
            // Inject `suppressed` and the Layer 1 outcome after rendering so
            // `Report` itself never gains fields (any new field breaks
            // downstream exhaustive struct literals — a semver major). Format
            // stays identical to `render_json` apart from the added keys.
            let mut json: serde_json::Value = serde_json::from_str(&report.render_json()?)?;
            if suppressed > 0 {
                json["suppressed"] = serde_json::json!(suppressed);
            }
            json["layer1"] = layer1;
            print_stdout(&format!("{}\n", serde_json::to_string_pretty(&json)?));
        }
        OutputFormat::Sarif => {
            print_stdout(&format!(
                "{}\n",
                report.render_sarif_with_outcome(
                    Some(layer.status()),
                    rejected_drops,
                    suppressed
                )?
            ));
        }
    }
    if flags.output == OutputFormat::Text
        && let Some(answers) = layer.answers()
    {
        print_stdout(&format!(
            "{}\n",
            policy.decision_line(risk_area, answers, verdict)
        ));
    }
    let fail_threshold = effective_fail_on(flags.fail_on.map(Severity::from), policy.fail_on);
    let severity_breach = report.findings.iter().any(|f| f.severity >= fail_threshold);
    Ok(gate_exit(verdict, severity_breach))
}

/// Effective `--fail-on` threshold: an explicit CLI flag overrides
/// `policy.fail_on`; otherwise the policy default applies.
fn effective_fail_on(cli: Option<Severity>, policy: Severity) -> Severity {
    cli.unwrap_or(policy)
}

/// The Layer 1 outcome injected additively into JSON reports (issue #101):
/// whether the decision layer ran, and how many `drop` decisions were
/// rejected by the severity floor. Skipped/failed are surfaced with the
/// same key so a degraded run is visible to machine consumers.
fn layer1_outcome(layer: &DecisionLayer, rejected_drops: usize) -> serde_json::Value {
    serde_json::json!({
        "status": layer.status(),
        "rejected_drops": rejected_drops,
    })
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
    use super::{effective_fail_on, gate_exit, layer1_outcome};
    use furet_cli::decision::DecisionLayer;
    use furet_cli::findings::Severity;
    use furet_cli::policy::Verdict;

    #[test]
    fn layer1_outcome_reports_status_and_rejected_drops() {
        // Arrange: all three decision-layer states.
        let skipped = DecisionLayer::Skipped;
        let failed = DecisionLayer::Failed("call failed".to_string());
        // Act + Assert: status string flows through; rejected_drops passes verbatim.
        assert_eq!(layer1_outcome(&skipped, 0)["status"], "skipped");
        assert_eq!(layer1_outcome(&failed, 0)["status"], "failed");
        let outcome = layer1_outcome(&skipped, 2);
        assert_eq!(outcome["rejected_drops"], 2);
        // Failure carries the warning in the text header, not in the JSON key.
        assert!(skipped.status() != failed.status());
    }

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
