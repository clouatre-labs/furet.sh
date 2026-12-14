// SPDX-License-Identifier: Apache-2.0
//! Negative fixture: percent and bps values within bounds.

pub fn fees() -> (i64, i64) {
    let fee_percent = 50;
    let fee_bps = 5_000;
    (fee_percent, fee_bps)
}
