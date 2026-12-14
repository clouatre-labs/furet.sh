// SPDX-License-Identifier: Apache-2.0
//! Near-miss fixture: boundary value exactly at the limit (10000 bps = 100%).

pub fn denominator() -> i64 {
    let bps_denominator = 10_000;
    bps_denominator
}
