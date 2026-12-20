// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! `furet` CLI entry point.

use clap::{Parser, Subcommand};
use furet_cli::findings::Severity;
use furet_cli::policy;
use furet_cli::report::OutputFormat;
use furet_cli::rules::registry;
use furet_cli::scan::ScanOptions;
use review::{OutputFormatArg, ReviewArgs, SeverityArg};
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
    Review(ReviewArgs),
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
        Command::Review(args) => review::run(args),
        Command::Scan {
            path,
            fail_on,
            excludes,
            output,
        } => scan(path, fail_on, excludes, output.into()),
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
) -> anyhow::Result<u8> {
    // Issue #99: policy resolution is cwd-independent — use the repo root
    // when inside one, otherwise the scan target itself.
    let repo_root = furet_cli::diff::repo_root().ok();
    let root = repo_root
        .clone()
        .unwrap_or_else(|| path.clone().unwrap_or_else(|| PathBuf::from(".")));
    let (policy, _notes) = policy::load(None, &root)?;
    let scan_root = path.unwrap_or_else(|| PathBuf::from("."));
    // Issue #156: stale suppressions are checked only on a whole-tree scan
    // (the repo root, no --exclude); canonicalize to absorb /var symlinks.
    let suppress_root = repo_root.filter(|r| {
        excludes.is_empty()
            && matches!(
                (r.canonicalize(), scan_root.canonicalize()),
                (Ok(a), Ok(b)) if a == b
            )
    });
    let opts = ScanOptions {
        root: scan_root,
        fail_on: fail_on.map(Severity::from),
        excludes,
        output,
        suppress_root,
    };
    furet_cli::scan::run(&opts, &policy).map(|c| c as u8)
}

fn policy_validate(policy_path: Option<PathBuf>) -> anyhow::Result<u8> {
    let root = furet_cli::diff::repo_root().unwrap_or_else(|_| PathBuf::from("."));
    let (policy, notes) = policy::load(policy_path.as_deref(), &root)?;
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
        println!(
            "{}\n  severity: {}\n  confidence: {}\n  {}\n  authority: {}",
            m.id, m.severity, confidence, m.description, m.authority,
        );
    }
    Ok(0)
}
