// SPDX-License-Identifier: Apache-2.0
//! Negative fixture: parse failure is propagated, not swallowed.

pub fn load(s: &str) -> anyhow::Result<Config> {
    let cfg: Config = serde_json::from_str(s)?;
    Ok(cfg)
}
