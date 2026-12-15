// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! `furet` CLI entry point.

use clap::{Parser, Subcommand, ValueEnum};
use furet_cli::decision::{self, DecisionLayer};
use furet_cli::diff::{self, DiffTarget, changed_files};
use furet_cli::findings::{Finding, Severity};
use furet_cli::policy::{self, Verdict};
use furet_cli::report::{OutputFormat, Report};
use furet_cli::rules::registry;
use furet_cli::scan::ScanOptions;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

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
        output: OutputFormatArg,
        /// Force Layer 0 only (skip the decision-model call).
        #[arg(long, default_value_t = false)]
        no_model: bool,
        /// Path to a policy file (furet.toml).
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Print a timing summary to stderr.
        #[arg(long, default_value_t = false)]
        verbose: bool,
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
        /// Output format.
        #[arg(long, value_enum, default_value = "text")]
        output: OutputFormatArg,
        /// Print a timing summary to stderr.
        #[arg(long, default_value_t = false)]
        verbose: bool,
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
enum OutputFormatArg {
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
            verbose,
        } => review(ReviewArgs {
            reference,
            base,
            staged,
            fail_on,
            output: output.into(),
            no_model,
            policy_path: policy,
            verbose,
        }),
        Command::Scan {
            path,
            fail_on,
            excludes,
            output,
            verbose,
        } => scan(path, fail_on, excludes, output.into(), verbose),
        Command::Policy { command } => match command {
            PolicyCommand::Validate { policy } => policy_validate(policy),
        },
        Command::Rules { command } => match command {
            RulesCommand::List => rules_list(),
        },
    }
}

/// Arguments for a review run, grouped to keep the entry point readable.
struct ReviewArgs {
    reference: Option<String>,
    base: Option<String>,
    staged: bool,
    fail_on: Option<SeverityArg>,
    output: OutputFormat,
    no_model: bool,
    policy_path: Option<PathBuf>,
    verbose: bool,
}

fn review(args: ReviewArgs) -> anyhow::Result<u8> {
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

fn scan(
    path: Option<PathBuf>,
    fail_on: Option<SeverityArg>,
    excludes: Vec<String>,
    output: OutputFormat,
    verbose: bool,
) -> anyhow::Result<u8> {
    let (policy, _notes) = policy::load(None)?;
    let opts = ScanOptions {
        root: path.unwrap_or_else(|| PathBuf::from(".")),
        fail_on: fail_on.map(Severity::from),
        excludes,
        output,
        verbose,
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
