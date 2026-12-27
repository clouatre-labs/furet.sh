// SPDX-License-Identifier: Apache-2.0
//! Positive fixture: camelCase words containing `rate` still fire (issue #262).

pub fn limits() -> i64 {
    let rateLimit = -1;
    let firingRate = -1;
    rateLimit + firingRate
}
