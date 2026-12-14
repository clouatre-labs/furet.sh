// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Minimal policy: a built-in default table in code for M0.

use crate::findings::Severity;
use serde::Serialize;

/// Effective review policy for M0.
#[derive(Debug, Clone, Serialize)]
pub struct Policy {
    /// Lowest severity that makes `furet` exit non-zero.
    pub fail_on: Severity,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            fail_on: Severity::Issue,
        }
    }
}

impl Policy {
    /// Load a policy. External `furet.toml` parsing is a stub for M0:
    /// a missing file is a polite error, an existing file is reported
    /// as not yet supported and the default is returned.
    pub fn load(path: Option<&std::path::Path>) -> anyhow::Result<(Self, Vec<String>)> {
        let mut notes = Vec::new();
        if let Some(p) = path {
            if !p.exists() {
                anyhow::bail!("policy file not found: {}", p.display());
            }
            notes.push(
                "note: external policy parsing (furet.toml) is not yet implemented; using built-in defaults"
                    .to_string(),
            );
        }
        Ok((Self::default(), notes))
    }
}
