// SPDX-License-Identifier: Apache-2.0
//! Positive fixture: bps value over the 10000 maximum.

pub fn fee_cap() -> i64 {
    let max_fee_bps = 15_000;
    max_fee_bps
}
