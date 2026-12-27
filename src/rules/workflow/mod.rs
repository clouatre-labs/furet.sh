// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! GitHub Actions workflow rules: token permissions, untrusted checkout,
//! and cron schedules that cannot fire as intended.

mod cron_window;
mod env_mismatch;
mod missing_permission;
mod pull_request_target;
mod removed_permissions;

pub use cron_window::CronWindow;
pub use env_mismatch::EnvMismatch;
pub use missing_permission::MissingPermission;
pub use pull_request_target::PullRequestTarget;
pub use removed_permissions::RemovedPermissions;

use regex::Regex;
use std::sync::LazyLock;

/// Whether `path` is a GitHub Actions workflow file.
pub(super) fn is_workflow(path: &str) -> bool {
    let p = path.replace('\\', "/");
    p.starts_with(".github/workflows/") && (p.ends_with(".yml") || p.ends_with(".yaml"))
}

/// 1-based line number of the line containing `offset` (issue #186).
pub(super) fn line_at(content: &str, offset: usize) -> u32 {
    content[..offset].matches('\n').count() as u32 + 1
}

pub(super) static PERMISSIONS_BLOCK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?im)^\s*permissions:").expect("valid regex"));

pub(super) static GRANTED_SCOPE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?im)^\s+(pull-requests|contents)\s*:\s*(write|all)|^\s*permissions:\s*(write-all|read-all)").expect("valid regex")
});

/// Scopes that satisfy write usage of `gh pr` (issue #263): inline
/// `write|all` scopes and the `write-all` shorthand only. `read-all` and
/// read-level scopes grant no write access and are deliberately excluded.
pub(super) static WRITE_SCOPE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?im)^\s+(pull-requests|contents)\s*:\s*(write|all)|^\s*permissions:\s*write-all")
        .expect("valid regex")
});

/// Any-value scope line in the post-image (#264): a scope key carrying any
/// value (e.g. a `write` -> `read` hardening) counts as retained scope
/// evidence and silences scope-only removal findings.
pub(super) static ADDED_SCOPE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?im)^\s+(pull-requests|contents)\s*:\s*\S|^\s*permissions:\s*\S")
        .expect("valid regex")
});
