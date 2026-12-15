// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let diff = String::from_utf8_lossy(data);
    let files = furet_cli::diff::parse_unified_diff(&diff);
    let _ = furet_cli::decision::classify_risk_area(&files);
});
