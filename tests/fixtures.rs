// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright © 2026 clouatre-labs

//! Fixture harness: the Layer 0 gate. Walks `fixtures/rules/` and asserts
//! that each rule's findings match the per-directory `expected.json`.
//!
//! Layout (see fixtures/README.md):
//! - `positive.*` — must fire
//! - `negative.*` — must not fire
//! - `near-miss.*` — anti-fixture, must not fire
//!
//! Rules are pure functions, so the harness runs `check()` directly over the
//! fixture files; path applicability is asserted separately below (the
//! fixture tree does not live under the paths rules apply to).

use std::fs;
use std::path::{Path, PathBuf};

use furet_cli::diff::parse_unified_diff;
use furet_cli::policy::{Policy, parse_toml};
use furet_cli::rules::registry;

#[derive(Debug, PartialEq, serde::Deserialize)]
struct Expected {
    severity: String,
    /// Files where the rule must fire (rule id comes from the dir name).
    findings: Vec<String>,
}

fn fixture_dirs(root: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut families: Vec<PathBuf> = fs::read_dir(root)
        .expect("read fixtures/rules")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    families.sort();
    for family in families {
        let mut rules: Vec<PathBuf> = fs::read_dir(&family)
            .expect("read family dir")
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        rules.sort();
        dirs.extend(rules);
    }
    dirs
}

#[test]
fn every_fixture_dir_matches_expected_findings() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/rules");
    let rules = registry();
    let dirs = fixture_dirs(&root);
    assert!(!dirs.is_empty(), "no fixture directories found");

    for dir in dirs {
        let rel = dir
            .strip_prefix(&root)
            .expect("fixture dir under root")
            .to_string_lossy()
            .to_string();
        let rule_id = rel.replace('\\', "/");
        let rule = rules
            .iter()
            .find(|r| r.meta().id == rule_id)
            .unwrap_or_else(|| panic!("rule {rule_id} not registered"));

        // Per-dir policy: a furet.toml fixture with an [environments]
        // table supplies the inventory the rule checks against; otherwise
        // the built-in defaults apply (empty inventory, pure-check path).
        let policy = match fs::read_to_string(dir.join("furet.toml")) {
            Ok(src) => {
                parse_toml(&src, rule_id.clone())
                    .unwrap_or_else(|e| panic!("{rule_id}: parse furet.toml: {e}"))
                    .0
            }
            Err(_) => Policy::default(),
        };

        let expected = serde_json::from_str::<Expected>(
            &fs::read_to_string(dir.join("expected.json"))
                .unwrap_or_else(|e| panic!("{rule_id}: read expected.json: {e}")),
        )
        .unwrap_or_else(|e| panic!("{rule_id}: parse expected.json: {e}"));

        // Assert: severity is a rule-level property, asserted once; the
        // finding list asserts per-file multiplicity by repeating a file
        assert_eq!(
            expected.severity,
            rule.meta().severity.as_str(),
            "severity mismatch for rule {rule_id}"
        );
        let mut actual: Vec<String> = Vec::new();
        let mut entries: Vec<PathBuf> = fs::read_dir(&dir)
            .expect("read fixture dir")
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.file_name() != Some(std::ffi::OsStr::new("expected.json"))
                    && p.file_name() != Some(std::ffi::OsStr::new("furet.toml"))
                    && p.extension() != Some(std::ffi::OsStr::new("diff"))
            })
            .collect();
        entries.sort();
        for file in entries {
            let name = file
                .file_name()
                .and_then(|n| n.to_str())
                .expect("utf8 file name")
                .to_string();
            let content = fs::read_to_string(&file).expect("utf8 fixture");
            for _ in rule.check(&name, &content, &policy) {
                actual.push(name.clone());
            }
        }
        // Diff-mode rules are gated through *.diff fixtures (excluded
        // from the plain check() loop above): the harness parses each
        // diff with parse_unified_diff and feeds the result to
        // check_diff, so rules stay pure and the finding list asserts
        // per-file multiplicity the same way. A diff fixture has no
        // post-image, so the content is empty.
        let mut diff_entries: Vec<PathBuf> = fs::read_dir(&dir)
            .expect("read fixture dir")
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.is_file() && p.extension() == Some(std::ffi::OsStr::new("diff")))
            .collect();
        diff_entries.sort();
        for file in diff_entries {
            let name = file
                .file_name()
                .and_then(|n| n.to_str())
                .expect("utf8 file name")
                .to_string();
            let content = fs::read_to_string(&file).expect("utf8 fixture");
            let files = parse_unified_diff(&content);
            for _ in rule.check_diff(&name, "", &files) {
                actual.push(name.clone());
            }
        }
        actual.sort();
        let mut expected_files = expected.findings;
        expected_files.sort();
        assert_eq!(
            actual, expected_files,
            "fixture mismatch for rule {rule_id}"
        );
    }
}

#[test]
fn registry_covers_every_fixture_rule() {
    // Arrange: the fixture tree and the registry.
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/rules");
    let rules = registry();
    // Act: count fixture rule dirs and registered rules.
    let fixture_count = fixture_dirs(&root).len();
    // Assert: one fixture dir per registered rule.
    assert_eq!(
        fixture_count,
        rules.len(),
        "expected one fixture dir per registered rule"
    );
    for dir in fixture_dirs(&root) {
        let rule_id = dir
            .strip_prefix(&root)
            .expect("under root")
            .to_string_lossy()
            .replace('\\', "/");
        assert!(
            rules.iter().any(|r| r.meta().id == rule_id),
            "fixture rule {rule_id} missing from registry"
        );
    }
}

#[test]
fn path_applicability_matches_spec() {
    let rules = registry();
    let applies = |id: &str, path: &str| -> bool {
        rules
            .iter()
            .find(|r| r.meta().id == id)
            .expect("rule registered")
            .applies(path)
    };

    // Workflow rules: only .github/workflows YAML.
    assert!(applies("wf/missing-permission", ".github/workflows/ci.yml"));
    assert!(applies("wf/cron-window", ".github/workflows/nightly.yaml"));
    assert!(!applies("wf/cron-window", "src/lib.rs"));
    assert!(!applies("wf/pull-request-target", "docs/workflows.yml"));

    // Secrets rule: any path except tests/, fixtures/ and eval-data
    // lots/ trees, at any depth (issues #106, #252). Component-exact:
    // filenames like `lots.json` or `lots.old` still apply.
    assert!(applies("sec/hardcoded-secret", "src/main.rs"));
    assert!(!applies("sec/hardcoded-secret", "tests/cli.rs"));
    assert!(!applies("sec/hardcoded-secret", "fixtures/scan/app.js"));
    assert!(!applies("sec/hardcoded-secret", "pkg/tests/helper.rs"));
    assert!(!applies(
        "sec/hardcoded-secret",
        "crates/x/fixtures/sample.py"
    ));
    assert!(!applies("sec/hardcoded-secret", "lots/L7/traps.json"));
    assert!(!applies("sec/hardcoded-secret", "lots/L7/data/traps.json"));
    assert!(applies("sec/hardcoded-secret", "src/lots.json"));
    assert!(applies("sec/hardcoded-secret", "src/lots.old/main.rs"));

    // Parsing rules: source extensions only.
    assert!(applies("parse/fail-open-cast", "src/lib.rs"));
    assert!(applies("parse/unknown-to-permissive", "app/index.mjs"));
    assert!(applies("parse/fail-open-cast", "app/index.cts"));
    assert!(!applies("parse/fail-open-cast", "README.md"));
    assert!(applies("parse/fail-open-cast", "app/component.tsx"));
    assert!(applies("parse/unknown-to-permissive", "app/component.tsx"));
    assert!(applies("parse/fail-open-cast", "app/config.py"));
    assert!(applies("parse/unknown-to-permissive", "app/config.py"));

    // Numeric rules: source extensions including Solidity.
    assert!(applies("num/percent-bounds", "contracts/Token.sol"));
    assert!(applies("num/constant-order-of-magnitude", "src/math.ts"));
    assert!(!applies("num/percent-bounds", "docs/spec.md"));

    // Oversize rule: data formats are skipped (issue #106); tracked
    // source-like files stay in scope regardless of size.
    assert!(!applies("hygiene/oversize-file", "assets/data.json"));
    assert!(!applies("hygiene/oversize-file", "patches/fix.patch"));
    assert!(!applies("hygiene/oversize-file", "docs/logo.svg"));
    assert!(!applies("hygiene/oversize-file", "dist/bundle.min.js"));
    assert!(applies("hygiene/oversize-file", "src/big.py"));
    assert!(applies("hygiene/oversize-file", "db/migration.sql"));
}
