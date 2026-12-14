// SPDX-License-Identifier: Apache-2.0
//! Near-miss fixture: an explicit, meaningful fallback (not a silent default).

pub fn port(raw: &str) -> u16 {
    raw.trim().parse::<u16>().unwrap_or(8080)
}
