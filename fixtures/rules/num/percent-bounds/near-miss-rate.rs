// SPDX-License-Identifier: Apache-2.0
//! Near-miss fixture: `rate` as substring of unrelated identifiers (issue #262).

pub fn iterate() -> i64 {
    let iterate = -1;
    let lastGenerated = -1;
    let ITERATE = -1;
    iterate + lastGenerated + ITERATE
}
