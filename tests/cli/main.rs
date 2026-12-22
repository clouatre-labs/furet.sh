// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Integration tests for the `furet` binary.

#[path = "../common/mod.rs"]
mod common;

mod diff_targeting;
mod exit_contract;
mod output;
mod policy;
mod rules;
mod scan;

use common::bin;
use std::path::PathBuf;

pub(crate) fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/scan")
}

pub(crate) fn review_staged_json(dir: &PathBuf) -> (i32, String, String) {
    let out = bin()
        .args(["review", "--staged", "--no-model", "--output", "json"])
        .current_dir(dir)
        .output()
        .expect("run furet review");
    (
        out.status.code().unwrap(),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}
