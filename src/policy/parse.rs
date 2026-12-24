// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! `furet.toml` loading and parsing with lenient-value warnings.

use super::{Policy, RiskRule};
use crate::findings::Severity;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::Path;

/// Keys a table does not declare, kept so the loader can warn on them.
type Unknown = BTreeMap<String, toml::Value>;

/// A well-typed value, or the raw one so the loader warns and falls back (policy v1).
#[derive(Deserialize)]
#[serde(untagged)]
enum Lenient<T> {
    Valid(T),
    Invalid(toml::Value),
}

/// On-disk `furet.toml`; `[environments]` is strict so a typo cannot disable a rule.
#[derive(Deserialize, Default)]
#[serde(default)]
struct PolicyFile {
    policy: Option<PolicyMeta>,
    gate: GateTable,
    risk: BTreeMap<String, Lenient<RiskTable>>,
    environments: EnvironmentsTable,
    #[serde(flatten)]
    unknown: Unknown,
}

#[derive(Deserialize)]
struct PolicyMeta {
    version: Option<i64>,
    #[serde(flatten)]
    unknown: Unknown,
}

#[derive(Deserialize, Default)]
struct GateTable {
    fail_on: Option<Lenient<Vec<Lenient<Severity>>>>,
    needs_human_threshold: Option<Lenient<f64>>,
    #[serde(flatten)]
    unknown: Unknown,
}

#[derive(Deserialize)]
struct RiskTable {
    #[serde(flatten)]
    rule: RiskRule,
    #[serde(flatten)]
    unknown: Unknown,
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct EnvironmentsTable {
    protected: Vec<String>,
}

fn warn_unknown(warnings: &mut Vec<String>, unknown: Unknown, table: &str) {
    for key in unknown.into_keys() {
        warnings.push(format!("unknown key {key:?} in {table}; ignored"));
    }
}

/// Load the effective policy with precedence (SPEC §10): explicit
/// `--policy` path, then repo-root `furet.toml` (`repo_root` is the
/// resolved `git rev-parse --show-toplevel`, issue #99), then built-in
/// defaults. First found wins; no merge semantics.
pub fn load(explicit: Option<&Path>, repo_root: &Path) -> anyhow::Result<(Policy, Vec<String>)> {
    let (path, source) = match explicit {
        Some(p) => (p.to_path_buf(), p.display().to_string()),
        None => (repo_root.join("furet.toml"), "repo furet.toml".to_string()),
    };
    if explicit.is_none() && !path.is_file() {
        return Ok((Policy::default(), Vec::new()));
    }
    let text = std::fs::read_to_string(&path)
        .map_err(|e| anyhow::anyhow!("policy file not readable: {}: {e}", path.display()))?;
    parse_toml(&text, source)
}

/// Parse `furet.toml` text into a policy. Unknown keys and invalid
/// `[gate]`/`[risk]` values warn; a version other than 1 or an invalid
/// `[environments]` table fails hard.
pub fn parse_toml(text: &str, source: String) -> anyhow::Result<(Policy, Vec<String>)> {
    let file: PolicyFile = toml::from_str(text)?;
    let mut policy = Policy {
        source,
        protected_environments: file.environments.protected,
        ..Policy::default()
    };
    let mut warnings: Vec<String> = file
        .unknown
        .into_keys()
        .map(|k| format!("unknown top-level key {k:?} in policy file; ignored"))
        .collect();

    if let Some(meta) = file.policy {
        warn_unknown(&mut warnings, meta.unknown, "[policy]");
        match meta.version {
            Some(1) => {}
            Some(other) => anyhow::bail!("unsupported policy version {other}; expected 1"),
            None => anyhow::bail!("[policy] version must be an integer; expected 1"),
        }
    }

    warn_unknown(&mut warnings, file.gate.unknown, "[gate]");
    match file.gate.fail_on {
        Some(Lenient::Valid(severities)) => {
            let mut parsed = Vec::new();
            for v in severities {
                match v {
                    Lenient::Valid(s) => parsed.push(s),
                    Lenient::Invalid(v) => warnings.push(format!(
                        "unknown severity {} in [gate] fail_on; ignored",
                        v.as_str().unwrap_or("<non-string>")
                    )),
                }
            }
            match parsed.into_iter().min() {
                Some(s) => policy.fail_on = s,
                None => warnings.push("[gate] fail_on is empty; using default issue".to_string()),
            }
        }
        // Issue #105: never fall back to the default silently.
        Some(Lenient::Invalid(_)) => warnings.push(
            "[gate] fail_on must be an array of severities, e.g. [\"issue\"]; the value was ignored and the default issue applies"
                .to_string(),
        ),
        None => {}
    }
    match file.gate.needs_human_threshold {
        Some(Lenient::Valid(f)) if (0.0..=1.0).contains(&f) => policy.needs_human_threshold = f,
        Some(_) => warnings.push(
            "[gate] needs_human_threshold must be a number in [0.0, 1.0]; ignored".to_string(),
        ),
        None => {}
    }

    for (area, rule) in file.risk {
        match rule {
            Lenient::Valid(t) => {
                warn_unknown(&mut warnings, t.unknown, &format!("[risk.{area}]"));
                policy.risk.insert(area.trim().to_lowercase(), t.rule);
            }
            Lenient::Invalid(v) if !v.is_table() => {
                warnings.push(format!("[risk.{area}] must be a table; ignored"))
            }
            Lenient::Invalid(_) => warnings.push(format!(
                "[risk.{area}] needs known verdict and min_severity strings; ignored"
            )),
        }
    }

    Ok((policy, warnings))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Verdict;

    #[test]
    fn parses_valid_table() {
        let text = r#"
[policy]
version = 1

[gate]
fail_on = ["issue"]
needs_human_threshold = 0.70

[risk]
money = { verdict = "request_changes", min_severity = "suggestion" }

[environments]
protected = ["production"]
"#;
        let (policy, warnings) = parse_toml(text, "test".to_string()).unwrap();
        assert!(warnings.is_empty());
        assert_eq!(policy.version, 1);
        assert_eq!(policy.protected_environments, ["production"]);
        assert_eq!(policy.fail_on, Severity::Issue);
        assert!((policy.needs_human_threshold - 0.70).abs() < f64::EPSILON);
        assert_eq!(policy.source, "test");
        let money = policy.risk.get("money").unwrap();
        assert_eq!(money.verdict, Verdict::RequestChanges);
        assert_eq!(money.min_severity, Severity::Suggestion);
    }

    #[test]
    fn missing_explicit_file_is_an_error_but_defaults_load_cleanly() {
        // An explicitly requested missing policy file is a usage error.
        assert!(load(Some(Path::new("/nonexistent/furet.toml")), Path::new(".")).is_err());
        // No explicit path (and no config files present) -> built-in defaults.
        let (policy, warnings) = load(None, Path::new(".")).unwrap();
        assert!(warnings.is_empty());
        assert_eq!(policy.version, 1);
        assert_eq!(policy.fail_on, Severity::Issue);
        assert!(policy.risk.contains_key("money"));
    }

    #[test]
    fn bad_version_is_a_hard_error() {
        let text = "[policy]\nversion = 99\n";
        let err = parse_toml(text, "test".to_string()).unwrap_err();
        assert!(err.to_string().contains("unsupported policy version 99"));
    }

    #[test]
    fn unknown_keys_warn_but_do_not_error() {
        let text = r#"
[policy]
version = 1
mystery = true

[gate]
fail_on = ["issue", "banana"]
nope = 1

[risk]
ci = { verdict = "needs_human", min_severity = "warning", extra = 1 }
"#;
        let (policy, warnings) = parse_toml(text, "test".to_string()).unwrap();
        assert_eq!(warnings.len(), 4, "warnings: {warnings:?}");
        assert!(warnings.iter().any(|w| w.contains("mystery")));
        assert!(warnings.iter().any(|w| w.contains("banana")));
        assert_eq!(policy.risk.get("ci").unwrap().verdict, Verdict::NeedsHuman);
    }

    #[test]
    fn drop_and_escalate_threshold_are_unknown_keys_and_warn() {
        let text =
            "[policy]\nversion = 1\n\n[gate]\ndrop_threshold = 0.25\nescalate_threshold = 0.80\n";
        let (policy, warnings) = parse_toml(text, "test".to_string()).unwrap();
        assert_eq!(warnings.len(), 2, "warnings: {warnings:?}");
        assert!(warnings[0].contains("drop_threshold"));
        assert!(warnings[1].contains("escalate_threshold"));
        assert_eq!(policy.version, 1);
    }
}
