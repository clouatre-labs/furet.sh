# Fixtures

Layer 0 rule fixtures. Two trees live here:

- `scan/` — M0 end-to-end fixtures exercised by `tests/cli.rs` via
  `furet scan`. Unchanged since M0.
- `rules/<rule-id-with-slashes>/` — per-rule fixture directories exercised by
  the Layer 0 gate in `tests/fixtures.rs`. One directory per registered rule,
  named after the rule id (`wf/cron-window` → `rules/wf/cron-window/`).

## Per-rule layout

Each rule directory contains exactly four files:

- `positive.*` — input that must produce a finding.
- `negative.*` — input that must produce no finding.
- `near-miss.*` — anti-fixture: input designed to look like a match but that
  must produce no finding (guards against over-broad rules).
- `expected.json` — the full expected finding list for the directory: an
  array of `{rule_id, severity, file}` objects. Normally exactly one entry
  naming the positive fixture; the negative and near-miss fixtures must
  never appear.

## How the harness runs

Rules are pure functions over file content, so `tests/fixtures.rs` calls
each rule's `check()` directly on its fixture files and compares the
findings to `expected.json`. Path applicability (which globs/extensions a
rule accepts, including the secrets rule's `tests/` and `fixtures/`
exclusions) is asserted separately in
`tests/fixtures.rs::path_applicability_matches_spec`, since the fixture tree
itself does not live under the paths the rules apply to.

The gate runs under plain `cargo test` with no network and no keys, so it is
part of the existing CI.
