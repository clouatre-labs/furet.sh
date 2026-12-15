// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! furet — local-first deterministic code review CLI.
//!
//! Layer 0 runs deterministic rules over git diffs and file trees.
//! Layer 1 (a single decision-model call) is intentionally out of scope for M0.

pub mod decision;
pub mod diff;
pub mod findings;
pub mod policy;
pub mod report;
pub mod rules;
pub mod scan;
pub mod suppress;

/// Minimum tree size to trigger `hygiene/oversize-file` (lines).
pub const OVERSIZE_FILE_LINES: usize = 400;
