// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! furet — local-first deterministic code review CLI.
//!
//! Layer 0 runs deterministic rules over git diffs and file trees.
//! Layer 1 optionally adds one decision-model call (Clef 2) whose typed
//! keep/drop/escalate answers are advisory: recorded in the local run log
//! only, never gating.

#[doc(hidden)]
pub mod decision;
#[doc(hidden)]
pub mod diff;
#[doc(hidden)]
pub mod findings;
#[doc(hidden)]
pub mod policy;
#[doc(hidden)]
pub mod report;
#[doc(hidden)]
pub mod rules;
#[doc(hidden)]
pub mod scan;
#[doc(hidden)]
pub mod suppress;
#[doc(hidden)]
pub mod telemetry;

#[doc(hidden)]
/// Longest file, in lines, that `hygiene/oversize-file` accepts.
pub const OVERSIZE_FILE_LINES: usize = 400;
