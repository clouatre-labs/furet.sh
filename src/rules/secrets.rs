// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Hardcoded-secret detection, ported from aptu's security pattern list.

use super::{Rule, RuleMeta};
use crate::findings::{Confidence, Finding, Severity};
use crate::policy::Policy;
use regex::Regex;
use std::sync::LazyLock;

/// Credential-detection patterns, ported from aptu
/// (clouatre-labs/aptu, crates/aptu-core/src/security/patterns.json,
/// entries `hardcoded-api-key`, `hardcoded-password`, `leaked-github-token`).
/// Data copied with attribution; furet does not depend on the aptu crate.
/// Authority: OWASP — hardcoded credentials (CWE-798).
static PATTERNS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        r#"(?i)(api[_-]?key|secret[_-]?key|access[_-]?token)\s*[=:]\s*["']([a-zA-Z0-9_\-]{20,})["']"#,
        r#"(?i)(password|passwd|pwd)\s*[=:]\s*["']([^"']{8,})["']"#,
        r#"((?:ghp_|ghs_|ghu_|gho_|github_pat_)[A-Za-z0-9_]{30,})"#,
        // AWS access key id (issue #102): AKIA/ASIA + 16 uppercase digits.
        r#"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"#,
        // PEM private-key block header, anchored to a real key-header
        // line (issue #106): prose quoting the header mid-line (runbooks,
        // comments) must not fire.
        r#"(?im)^[ \t]*-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[ \t]*$"#,
        // Slack token (issue #106 recall gap): xox[abprs] + hyphenated
        // segments; no checksum validation, so invalid-checksum fixtures
        // still match while staying push-protection-safe.
        r#"\b(xox[baprs]-[A-Za-z0-9]{10,12}-[A-Za-z0-9]{10,14}-[A-Za-z0-9]{16,})\b"#,
        // JWT: three base64url segments (header.payload.signature).
        r#"\b(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_.+/=-]{10,})\b"#,
        // Database URL with inline credentials (.env-style).
        r#"((?:postgres|postgresql|mysql|mongodb|mongodb\+srv|redis|amqp)://[^[:space:]@"']+:[^[:space:]@"']+@)"#,
    ]
    .iter()
    .map(|p| Regex::new(p).expect("valid regex"))
    .collect()
});

/// Redact a matched secret: show only the first 4 characters and its length.
fn redact(secret: &str) -> String {
    let prefix: String = secret.chars().take(4).collect();
    format!("{prefix}…[{} chars redacted]", secret.chars().count())
}

/// Replace every secret-shaped match in `text` with `[redacted]`, reusing
/// the hardcoded-credential patterns above (no duplicated regexes). Used
/// on diff added lines before any payload leaves the process for the
/// decision model.
pub fn redact_patterns(text: &str) -> String {
    let mut out = text.to_string();
    for re in PATTERNS.iter() {
        out = re
            .replace_all(&out, |caps: &regex::Captures| {
                let full = caps.get(0).expect("full match exists");
                let secret = caps.get(caps.len() - 1).expect("capture group exists");
                let keep = &caps[0][..secret.start() - full.start()];
                format!("{keep}[redacted]")
            })
            .into_owned();
    }
    out
}

/// Flag hardcoded credentials in source files.
pub struct HardcodedSecret;

impl Rule for HardcodedSecret {
    fn meta(&self) -> &RuleMeta {
        static META: RuleMeta = RuleMeta {
            id: "sec/hardcoded-secret",
            severity: Severity::Issue,
            confidence: Confidence::High,
            description: "Hardcoded credential (API key, password, or token) detected",
            authority: "https://cwe.mitre.org/data/definitions/798.html",
            remediation: "move the credential to an environment variable or secrets manager and rotate the exposed value",
        };
        &META
    }

    fn applies(&self, path: &str) -> bool {
        // Any text file, except test/fixture trees at any depth where
        // sample secrets are expected and intentional (issue #106: the
        // exclusion is per path component, so nested trees like
        // `pkg/tests/` are excluded too), and except eval-data trees
        // under a `lots/` component at any depth (issue #252: furet-eval
        // fixtures like `lots/L7/traps.json`).
        path.replace('\\', "/")
            .split('/')
            .all(|c| c != "tests" && c != "fixtures" && c != "lots")
    }

    fn check(&self, path: &str, content: &str, _policy: &Policy) -> Vec<Finding> {
        let mut findings = Vec::new();
        for (i, line) in content.lines().enumerate() {
            for (pi, re) in PATTERNS.iter().enumerate() {
                if let Some(cap) = re.captures(line) {
                    // The secret is the last capture group of each pattern.
                    let secret = cap.get(cap.len() - 1).expect("capture group exists");
                    // AWS documentation example keys are not real credentials
                    // (issue #251); skip them but let later patterns still test
                    // the line.
                    if pi == 3 && secret.as_str().ends_with("EXAMPLE") {
                        continue;
                    }
                    findings.push(self.meta().finding(
                        path,
                        (i + 1) as u32,
                        format!(
                            "hardcoded credential detected (matches pattern `{}`); value redacted: {}",
                            self.meta().id,
                            redact(secret.as_str()),
                        ),
                    ));
                    break;
                }
            }
        }
        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aws_real_key_fires_and_example_key_is_exempt() {
        // Arrange: construct both keys at runtime so no contiguous
        // secret-shaped literal lands in the source (issue #251).
        let real_body = "IOSFODNN7REALKEY";
        assert_eq!(real_body.len(), 16);
        assert!(
            real_body
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        );
        assert!(!real_body.ends_with("EXAMPLE"));
        let real_key = format!("AKIA{}", real_body);
        let example_key = format!("AKIA{}", "IOSFODNN7EXAMPLE");
        let rule = HardcodedSecret;

        // Act
        let real_findings = rule.check(
            "a.js",
            &format!("key = \"{}\";\n", real_key),
            &Policy::default(),
        );
        let example_findings = rule.check(
            "a.js",
            &format!("key = \"{}\";\n", example_key),
            &Policy::default(),
        );

        // Assert
        assert_eq!(real_findings.len(), 1);
        assert!(example_findings.is_empty());
    }
}
