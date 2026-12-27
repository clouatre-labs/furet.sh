// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Weekly Clef-2 live replay (SPEC §8.3): sends every live-eligible
//! `fixtures/eval/` envelope through the real decision path (`build_state`,
//! `build_questions`, `decision::call`) to the live Workers AI endpoint,
//! compares each finding's keep/drop/escalate choice with the recorded
//! answer, and writes a JSON drift report. The model never affects the
//! verdict or the findings (issue #266), so the offline replay
//! (`tests/eval_replay.rs`) covers those. Envelopes with `expected.error`
//! set (offline-only, e.g. malformed-finding) are skipped before any HTTP
//! call: they exercise degrade semantics the live path cannot reproduce.
//!
//! Exit codes: 0 all choices reproduced, 1 any drift (after all cases are
//! recorded), 2 transport error, 3 wording-version mismatch. A missing
//! credential pair prints `skipped: no credentials` and exits 0, so the
//! workflow degrades cleanly on forks without secrets.

#[path = "../tests/common/eval.rs"]
mod eval;

use eval::{Envelope, Record, build_finding, changed_files, envelopes, risk_area_from_str};
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use furet_cli::decision;
use furet_cli::findings::Finding;
use serde_json::json;

fn main() -> ExitCode {
    let Some(out_path) = std::env::args().nth(1) else {
        eprintln!("usage: eval-drift <drift.json>");
        return ExitCode::from(2);
    };
    let Some(creds) = decision::credentials() else {
        println!("skipped: no credentials");
        return ExitCode::SUCCESS;
    };

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/eval");
    let mut loaded = Vec::new();
    for path in envelopes(&root) {
        let raw = fs::read_to_string(&path).expect("read envelope");
        let env: Envelope =
            serde_json::from_str(&raw).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        // Wording guard runs before ANY HTTP call: stale answers never
        // reach the live endpoint (exit 3).
        if env.wording_version != decision::WORDING_VERSION {
            eprintln!(
                "{}: envelope wording_version {} does not match decision::WORDING_VERSION {}; \
                 re-record fixtures/eval",
                path.display(),
                env.wording_version,
                decision::WORDING_VERSION
            );
            return ExitCode::from(3);
        }
        // Offline-only envelopes (expected.error set) exercise the
        // malformed-call degrade path, which the live replay cannot
        // reproduce; skip them before any HTTP call so they neither
        // produce a record nor count as drift.
        if env.expected.error.is_some() {
            eprintln!(
                "{}: skipped: offline-only envelope (expected.error set)",
                path.display()
            );
            continue;
        }
        let stem = path.file_stem().unwrap().to_str().unwrap().to_string();
        assert_eq!(env.name, stem, "envelope name must match filename");
        loaded.push(env);
    }

    let mut records = Vec::new();
    for env in &loaded {
        let findings: Vec<Finding> = env.findings.iter().map(build_finding).collect();
        let files = env
            .diff_state
            .as_ref()
            .map(changed_files)
            .unwrap_or_default();
        let risk_area = risk_area_from_str(&env.risk_area);
        let state = decision::build_state(&files, &findings, risk_area);
        let questions = decision::build_questions(&findings);

        // One POST, 10 s timeout, no retry; errors are redacted.
        let answers = match decision::call(&creds, &state, &questions) {
            Ok(a) => a,
            Err(warning) => {
                eprintln!("{}: decision call failed: {warning}", env.name);
                return ExitCode::from(2);
            }
        };

        records.push(Record::new(env, &answers));
    }

    let total = records.len();
    let drifted = records.iter().filter(|r| r.drifted()).count();
    let report = json!({
        "records": records,
        "drift_summary": {"total": total, "drifted": drifted},
    });
    fs::write(
        &out_path,
        serde_json::to_string_pretty(&report).unwrap() + "\n",
    )
    .unwrap_or_else(|e| panic!("write {out_path}: {e}"));
    println!("eval-drift: {drifted} drifted of {total} cases");

    if drifted > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}
