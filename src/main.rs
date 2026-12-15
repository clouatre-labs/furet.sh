// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! `furet` CLI entry point.

use clap::{Parser, Subcommand, ValueEnum};
use furet_cli::findings::Severity;
use furet_cli::policy;
use furet_cli::report::OutputFormat;
use furet_cli::rules::registry;
use furet_cli::scan::ScanOptions;
use std::path::PathBuf;
use std::process::ExitCode;

mod review;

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
        } => review::review(review::ReviewArgs {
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
