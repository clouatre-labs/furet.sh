// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! `furet` CLI entry point.

use clap::{Parser, Subcommand};
use furet_cli::findings::Severity;
use furet_cli::policy;
use furet_cli::report::OutputFormat;
use furet_cli::rules::registry;
use furet_cli::scan::ScanOptions;
use review::ReviewArgs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

mod review;

#[derive(Debug, Parser)]
#[command(
    name = "furet",
    version,
    about = "Local-first deterministic code review CLI",
    after_help = "Exit codes: 0 = clean, 1 = findings at/above fail-on or a request_changes/needs_human verdict from a config-driven [risk] rule (Layer 1 answers are advisory and never gate), 2 = usage or environment error"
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
        /// Lowest severity that fails the run (overrides [gate] fail_on in furet.toml).
        #[arg(long, value_enum)]
        fail_on: Option<Severity>,
        /// Skip files with a path component equal to PATTERN or a name ending in it (repeatable).
        #[arg(long = "exclude", value_name = "PATTERN")]
        excludes: Vec<String>,
        /// Output format.
        #[arg(long, value_enum, default_value = "text")]
        output: OutputFormat,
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
    /// Validate the policy file and print the effective configuration as JSON.
    Validate {
        /// Path to a policy file (default: repo-root furet.toml, else built-in defaults).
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
    furet_cli::telemetry::mark_start();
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
        } => scan(path, fail_on, excludes, output),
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
    fail_on: Option<Severity>,
    excludes: Vec<String>,
    output: OutputFormat,
) -> anyhow::Result<u8> {
    // Policy and acceptances come from the repo containing the scan path,
    // whatever the cwd (#99, #342); outside a repo, from the path itself.
    let scan_root = path.unwrap_or_else(|| PathBuf::from("."));
    let repo_root = furet_cli::diff::repo_root(&scan_root).ok();
    let (policy, notes) = policy::load(None, repo_root.as_deref().unwrap_or(&scan_root))?;
    for note in notes {
        eprintln!("{note}");
    }
    // Issue #156: stale suppressions are checked only on a whole-tree scan
    // (the repo root, no --exclude); canonicalize to absorb /var symlinks.
    let whole_tree = repo_root.as_ref().is_some_and(|r| {
        excludes.is_empty()
            && matches!(
                (r.canonicalize(), scan_root.canonicalize()),
                (Ok(a), Ok(b)) if a == b
            )
    });
    let opts = ScanOptions {
        root: scan_root,
        fail_on,
        excludes,
        output,
        whole_tree,
        repo_root,
    };
    furet_cli::scan::run(&opts, &policy).map(|c| c as u8)
}

fn policy_validate(policy_path: Option<PathBuf>) -> anyhow::Result<u8> {
    let root = furet_cli::diff::repo_root(Path::new(".")).unwrap_or_else(|_| PathBuf::from("."));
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
        println!(
            "{}\n  severity: {}\n  confidence: {}\n  {}\n  authority: {}",
            m.id, m.severity, m.confidence, m.description, m.authority,
        );
    }
    Ok(0)
}
