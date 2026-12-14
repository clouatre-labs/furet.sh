// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! `furet` CLI entry point.

use clap::{Parser, Subcommand, ValueEnum};
use furet_cli::decision::{self, DecisionLayer};
use furet_cli::diff::{self, DiffTarget, changed_files};
use furet_cli::findings::{Finding, Severity};
use furet_cli::policy::{self, Verdict};
use furet_cli::report::Report;
use furet_cli::rules::registry;
use furet_cli::scan::ScanOptions;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Debug, Parser)]
#[command(
    name = "furet",
    version,
    about = "Local-first deterministic code review CLI",
    after_help = "Exit codes: 0 = clean, 1 = findings at/above fail-on, 2 = usage or environment error"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Review a git diff (Layer 0 rules + optional Layer 1 decision model).
    Review {
        /// Optional ref to review; defaults to the working tree.
        reference: Option<String>,
        /// Base ref to diff against; alone, diffs base...HEAD (PR-style).
        #[arg(long)]
        base: Option<String>,
        /// Review staged changes instead of the working tree.
        #[arg(long, default_value_t = false)]
        staged: bool,
        /// Lowest severity that fails the run (overrides policy.fail_on).
        #[arg(long, value_enum)]
        fail_on: Option<SeverityArg>,
        /// Output format.
        #[arg(long, value_enum, default_value = "text")]
        output: OutputFormat,
        /// Force Layer 0 only (skip the decision-model call).
        #[arg(long, default_value_t = false)]
        no_model: bool,
        /// Path to a policy file (furet.toml).
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Post the report as a PR comment via `gh` (requires --pr).
        #[arg(long, default_value_t = false)]
        post: bool,
        /// PR number to comment on (required by --post).
        #[arg(long)]
        pr: Option<u64>,
    },
    /// Scan a file tree with deterministic rules.
    Scan {
        /// Directory to scan; defaults to the current directory.
        path: Option<PathBuf>,
        /// Lowest severity that fails the run.
        #[arg(long, value_enum)]
        fail_on: Option<SeverityArg>,
        /// Exclude paths whose component or suffix matches (repeatable).
        #[arg(long = "exclude")]
        excludes: Vec<String>,
        /// Write a SARIF 2.1.0 report to this file.
        #[arg(long)]
        sarif_output: Option<PathBuf>,
    },
    /// Inspect or validate the review policy.
    Policy {
        #[command(subcommand)]
        command: PolicyCommand,
    },
    /// List registered rules.
    Rules {
        #[command(subcommand)]
        command: RulesCommand,
    },
}

#[derive(Debug, Subcommand)]
enum PolicyCommand {
    /// Print the effective policy configuration.
    Validate {
        /// Path to a policy file; errors politely if missing.
        #[arg(long)]
        policy: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum RulesCommand {
    /// List all registered rules with metadata.
    List,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum SeverityArg {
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
enum OutputFormat {
    Text,
    Json,
    Sarif,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        std::result::Result::Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> anyhow::Result<u8> {
    match cli.command {
        Command::Review {
            reference,
            base,
            staged,
            fail_on,
            output,
            no_model,
            policy,
            post,
            pr,
        } => review(
            reference, base, staged, fail_on, output, no_model, policy, post, pr,
        ),
        Command::Scan {
            path,
            fail_on,
            excludes,
            sarif_output,
        } => scan(path, fail_on, excludes, sarif_output),
        Command::Policy { command } => match command {
            PolicyCommand::Validate { policy } => policy_validate(policy),
        },
        Command::Rules { command } => match command {
            RulesCommand::List => rules_list(),
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn review(
    reference: Option<String>,
    base: Option<String>,
    staged: bool,
    fail_on: Option<SeverityArg>,
    output: OutputFormat,
    no_model: bool,
    policy_path: Option<PathBuf>,
    post: bool,
    pr: Option<u64>,
) -> anyhow::Result<u8> {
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
    for f in &files {
        let content = diff::file_content(Path::new("."), &target, &f.path).unwrap_or_default();
        for r in rules.iter().filter(|r| r.applies(&f.path)) {
            findings.extend(r.check_with(&f.path, &content, &ctx));
        }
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

    // Merge Layer 0 findings with Layer 1 answers per policy thresholds.
    let verdict = policy.apply_gate(&mut findings, layer.answers());

    let layer_name = if layer.answers().is_some() {
        "decision"
    } else {
        "deterministic"
    };
    let report = Report::new(findings).with_gate_metadata(
        layer_name,
        verdict.as_str(),
        layer.answers().map(|a| a.needs_human),
    );
    let text_report = report.render_text();
    match output {
        OutputFormat::Text => print!("{text_report}"),
        OutputFormat::Json => println!("{}", report.render_json()?),
        OutputFormat::Sarif => println!("{}", report.render_sarif()?),
    }
    // M3 (SPEC §11): --post is explicit opt-in. Failure to post is a
    // warning; posting does not affect the gate exit code (which fails
    // on a NeedsHuman or RequestChanges verdict, see gate_exit).
    if post {
        match pr {
            None => anyhow::bail!("--post requires --pr <NUMBER>"),
            Some(pr_number) => {
                let body = furet_cli::post::comment_body(&text_report, &report.findings);
                if let Err(err) = furet_cli::post::post_comment(pr_number, &body) {
                    eprintln!("warning: failed to post PR comment: {err:#}");
                }
            }
        }
    }
    if output == OutputFormat::Text
        && let Some(answers) = layer.answers()
    {
        println!("{}", policy.decision_line(answers, verdict));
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

fn scan(
    path: Option<PathBuf>,
    fail_on: Option<SeverityArg>,
    excludes: Vec<String>,
    sarif_output: Option<PathBuf>,
) -> anyhow::Result<u8> {
    let (policy, _notes) = policy::load(None)?;
    let opts = ScanOptions {
        root: path.unwrap_or_else(|| PathBuf::from(".")),
        fail_on: fail_on.map(Severity::from),
        excludes,
        sarif_output,
    };
    furet_cli::scan::run(&opts, &policy).map(|c| c as u8)
}

fn policy_validate(policy_path: Option<PathBuf>) -> anyhow::Result<u8> {
    let (policy, notes) = policy::load(policy_path.as_deref())?;
    for note in notes {
        eprintln!("{note}");
    }
    println!("{}", serde_json::to_string_pretty(&policy)?);
    Ok(0)
}

fn rules_list() -> anyhow::Result<u8> {
    for rule in registry() {
        let m = rule.meta();
        let confidence = serde_json::to_value(m.confidence)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_default();
        // Per SPEC §7.3: `issue`-severity rules cannot be disabled without an
        // explicit, commented policy override; lower severities can.
        let override_status = if m.severity >= furet_cli::findings::Severity::Issue {
            "explicit policy override required to disable"
        } else {
            "disallowable via policy"
        };
        println!(
            "{}\n  severity: {}\n  confidence: {}\n  override: {}\n  {}\n  authority: {}",
            m.id, m.severity, confidence, override_status, m.description, m.authority,
        );
    }
    Ok(0)
}
