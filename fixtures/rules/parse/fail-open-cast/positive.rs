// SPDX-License-Identifier: Apache-2.0
//! Positive fixture: silent default after a parse call.

pub fn load(s: &str) -> Config {
    let cfg: Config = serde_json::from_str(s).unwrap_or_default();
    cfg
}
