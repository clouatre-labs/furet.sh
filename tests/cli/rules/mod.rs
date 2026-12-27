// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Rule-behavior review tests split from tests/cli.rs (issue #209).

use crate::common::json;

mod diff_pathology;
mod hygiene_whole_file;
mod removed_permissions;
mod workflow_diff_paths;

/// Line numbers of every finding in a `--output json` report.
pub(super) fn finding_lines(stdout: &str) -> Vec<(String, u64)> {
    let parsed = json(stdout);
    parsed["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["file"].as_str().unwrap().to_string(),
                f["line"].as_u64().unwrap(),
            )
        })
        .collect()
}
