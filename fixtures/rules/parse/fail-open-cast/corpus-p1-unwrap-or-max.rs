// SPDX-License-Identifier: Apache-2.0
//! Positive fixture: parse falls back to a MAX sentinel silently.

pub fn limit(raw: &str) -> u32 {
    let s = raw.trim();
    s.parse::<u32>().unwrap_or(u32::MAX)
}
