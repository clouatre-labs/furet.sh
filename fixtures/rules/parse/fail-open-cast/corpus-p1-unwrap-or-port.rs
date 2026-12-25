// SPDX-License-Identifier: Apache-2.0
//! Near-miss fixture: conservative numeric fallback stays quiet.

pub fn port(raw: &str) -> u16 {
    raw.trim().parse::<u16>().unwrap_or(0)
}
