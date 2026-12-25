// SPDX-License-Identifier: Apache-2.0
//! Positive fixture: wildcard match arm maps to a live state.

fn is_live(raw: &str) -> bool {
    let cfg: Config = serde_json::from_str(raw).unwrap_or_default();
    match cfg.mode {
        Mode::Test => false,
        _ => Live,
    }
}
