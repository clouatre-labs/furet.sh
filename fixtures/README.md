# Fixtures

Layer 0 rule fixtures. Two trees live here:

- `scan/` — end-to-end fixtures exercised by `tests/cli.rs` via
  `furet scan`.
- `rules/<rule-id-with-slashes>/` — per-rule fixture directories exercised by
  the Layer 0 gate in `tests/fixtures.rs`. One directory per registered rule,
  named after the rule id (`wf/cron-window` → `rules/wf/cron-window/`). A
  directory may hold any number of fixture files; the `exactly four files`
  claim of earlier revisions was wrong and is gone (issue #106).

## Per-rule layout

- `positive*` — input that must produce a finding (one expected hit per
  match; a file can appear more than once in `findings` when a rule emits
  several findings for it).
- `negative*` — input that must produce no finding.
- `near-miss*` — anti-fixture: input designed to look like a match but that
  must produce no finding (guards against over-broad rules).
- `expected.json` — the expected result envelope for the directory, an
  object with two keys:
  - `severity` — the rule's severity string (asserted once per rule);
  - `findings` — array of fixture file names where the rule must fire,
    repeated per finding. A file present on disk but absent from `findings`
    must produce no finding.
  A `furet.toml` file with an `[environments]` table (e.g. `wf/env-mismatch/`)
  supplies the directory's policy, and with it the protected-environment
  inventory.

## How the harness runs

Rules are pure functions over file content, so `tests/fixtures.rs` calls
each rule's `check()` directly on its fixture files and compares the
findings to `expected.json`. Path applicability (which globs/extensions a
rule accepts, including the secrets rule's component-wise `tests/` and
`fixtures/` exclusions) is asserted separately in
`tests/fixtures.rs::path_applicability_matches_spec`, since the fixture tree
itself does not live under the paths the rules apply to.

The gate runs under plain `cargo test` with no network and no keys, so it is
part of the existing CI.

## Recall corpus (`corpus-*` files)

Each `corpus-<name>` file is one realistic bug variant from the issue #106
recall sweep. Caught variants are listed in the rule's `expected.json` (so
the gate enforces no-regression); variants no rule catches are kept on disk
but unlisted, and documented in the table below. Misses are deliberate
records of known recall gaps, not silent passes.

| Variant fixture | Rule | Caught? |
| --- | --- | --- |
| `hygiene/oversize-file/corpus-oversize-python.py` | hygiene/oversize-file | caught |
| `hygiene/oversize-file/corpus-oversize-sql-migration.sql` | hygiene/oversize-file | caught |
| `hygiene/oversize-file/corpus-oversize-json-config.json` | hygiene/oversize-file | missed (data-file skip: by design) |
| `hygiene/oversize-file/corpus-oversize-patch.diff` | hygiene/oversize-file | missed (data-file skip: by design) |
| `hygiene/oversize-file/corpus-oversize-svg-icon.svg` | hygiene/oversize-file | missed (data-file skip: by design) |
| `hygiene/oversize-file/corpus-oversize-bundle.min.js` | hygiene/oversize-file | missed (minified skip: by design) |
| `num/percent-bounds/corpus-pct-over-100.py` | num/percent-bounds | caught |
| `num/percent-bounds/corpus-negative-rate.py` | num/percent-bounds | caught |
| `num/percent-bounds/corpus-bps-valid.js` | num/percent-bounds | missed (in-bounds value: negative case) |
| `num/percent-bounds/corpus-pct-boundary.ts` | num/percent-bounds | missed (boundary value is valid) |
| `num/percent-bounds/corpus-bps-boundary.rs` | num/percent-bounds | missed (boundary value is valid) |
| `num/percent-bounds/corpus-n1-typed-const.rs` | num/percent-bounds | caught (typed-const `: type` suffix, issue #114) |
| sweep `n2_objlit.ts` (not landed) | num/percent-bounds | missed (TS object-literal bounds: known miss, deferred — regex-only scope) |
| sweep `n3_cfg.toml` (not landed) | num/percent-bounds | missed (TOML outside `applies_numeric`: known miss by design) |
| `num/constant-order-of-magnitude/corpus-wei-floor.sol` | num/constant-order-of-magnitude | caught |
| `num/constant-order-of-magnitude/corpus-absurd-eth.ts` | num/constant-order-of-magnitude | caught |
| `num/constant-order-of-magnitude/corpus-wei-negligible.sol` | num/constant-order-of-magnitude | missed (sub-5-digit noise guard) |
| `num/constant-order-of-magnitude/corpus-usdc-decimals.sol` | num/constant-order-of-magnitude | caught (stablecoin decimals = 18, issue #118) |
| `num/constant-order-of-magnitude/corpus-dai-decimals.sol` | num/constant-order-of-magnitude | missed (DAI genuinely uses 18 decimals: negative case) |
| `num/constant-order-of-magnitude/corpus-usdt-decimals-six.sol` | num/constant-order-of-magnitude | missed (correct 6-decimal value: negative case) |
| `parse/fail-open-cast/corpus-p1-unwrap-or-max.rs` | parse/fail-open-cast | caught (`unwrap_or(MAX)` permissive fallback, issue #118) |
| `parse/fail-open-cast/corpus-p2-parseint-or-max.mjs` | parse/fail-open-cast | caught (`parseInt \|\| MAX` permissive default, issue #118) |
| `parse/fail-open-cast/corpus-p3-catch-default.ts` | parse/fail-open-cast | caught (split-line catch returning a permissive default, issue #118) |
| `parse/fail-open-cast/corpus-p3-catch-rethrow.ts` | parse/fail-open-cast | missed (catch rethrows: fail-closed, negative case) |
| `parse/fail-open-cast/corpus-p1-unwrap-or-port.rs` | parse/fail-open-cast | missed (conservative small default: negative case) |
| `parse/unknown-to-permissive/corpus-p4-match-live.rs` | parse/unknown-to-permissive | caught (`_ => Live` arm, issue #118) |
| `parse/unknown-to-permissive/corpus-p4-match-disabled.rs` | parse/unknown-to-permissive | missed (unknown arm fails closed: negative case) |
| `parse/fail-open-cast/corpus-p5-parseint-or-max.tsx` | parse/fail-open-cast | caught (TSX `parseInt \|\| MAX` permissive default, issue #118) |
| `parse/fail-open-cast/corpus-p6-except-return-max.py` | parse/fail-open-cast | caught (bare except returning a 5+-digit default, issue #118) |
| `parse/fail-open-cast/corpus-p6-except-rethrow.py` | parse/fail-open-cast | missed (except re-raises: fail-closed, negative case) |
| `parse/unknown-to-permissive/corpus-p5-wildcard-disabled.tsx` | parse/unknown-to-permissive | missed (TSX wildcard arm fails closed: negative case) |
| sweep `p5 .tsx` (not landed) | parse/fail-open-cast | caught (`corpus-p5-parseint-or-max.tsx`, issue #118) |
| sweep `p6 .py` (not landed) | parse/fail-open-cast | caught (`corpus-p6-except-return-max.py`, issue #118) |
| sweep `p7` (not landed) | — | unmapped (remaining parse-sweep variant from the 26-variant corpus: triage, issue #118) |
| `sec/hardcoded-secret/corpus-private-key.pem` | sec/hardcoded-secret | caught |
| `sec/hardcoded-secret/corpus-password.py` | sec/hardcoded-secret | caught |
| `sec/hardcoded-secret/corpus-mongodb-url.ts` | sec/hardcoded-secret | caught |
| `sec/hardcoded-secret/corpus-slack-token.js` | sec/hardcoded-secret | caught (checksum-invalid fixture is push-protection-safe) |
| `sec/hardcoded-secret/corpus-jwt-two-segments.js` | sec/hardcoded-secret | missed (two-segment JWT is a negative case) |
| sweep `s3.json` (not landed) | sec/hardcoded-secret | delegated (JSON-embedded secrets: Betterleaks) |
| sweep `s6.yml` (not landed) | sec/hardcoded-secret | delegated (unquoted YAML secrets: Betterleaks) |
| `wf/missing-permission/corpus-gh-api.yml` | wf/missing-permission | caught |
| `wf/missing-permission/corpus-read-only-permissions.yml` | wf/missing-permission | caught |
| `wf/missing-permission/corpus-no-gh.yml` | wf/missing-permission | missed (no `gh` usage: negative case) |
| `wf/missing-permission/corpus-w6-multiline-gh.yml` | wf/missing-permission | caught (bare indented `gh` line under `run: |`, issue #114) |
| `wf/pull-request-target/corpus-refs-pull-head.yml` | wf/pull-request-target | caught |
| `wf/pull-request-target/corpus-no-untrusted-checkout.yml` | wf/pull-request-target | missed (plain checkout: negative case) |
| `wf/pull-request-target/corpus-w3-headref.yml` | wf/pull-request-target | caught (`head.ref`/`head.repo.full_name` forms, issue #114) |
| `wf/pull-request-target/corpus-w4-ghcheckout.yml` | wf/pull-request-target | caught (`gh pr checkout` form, issue #114) |
| `wf/pull-request-target/corpus-w5-inline.yml` | wf/pull-request-target | caught (inline `on:` trigger form, issue #114) |
| `wf/cron-window/corpus-cron-4-fields.yml` | wf/cron-window | caught |
| `wf/cron-window/corpus-cron-dom-dow.yml` | wf/cron-window | caught |
| `wf/cron-window/corpus-cron-valid.yml` | wf/cron-window | missed (valid schedule: negative case) |
| sweep `w1_injection.yml` (not landed) | — | delegated (workflow script injection: zizmor/actionlint) |
| sweep `w2_unpinned.yml` (not landed) | — | delegated (unpinned third-party actions: zizmor/actionlint) |
| sweep `w7_cron_feb31.yml` (not landed) | — | delegated (invalid cron dates: zizmor/actionlint) |
| `wf/env-mismatch/corpus-env-staging.yml` | wf/env-mismatch | caught |
| `wf/env-mismatch/corpus-env-declared.yml` | wf/env-mismatch | missed (declared environment: negative case) |
| sweep `w11_env_expr.yml` (not landed) | wf/env-mismatch | missed (inline-map/expression environment: known miss, deferred — regex-only scope) |

Rows marked `sweep … (not landed)` record issue #114 recall-sweep variants that no Layer 0 rule catches; they are documented here rather than landed as fixture files, because the gate runs `check()` on every file in a rule directory regardless of path applicability and some of these variants would fire there. Delegated rows are covered by specialized external tools, not Furet rules.

## `eval/` — decision-layer calibration corpus

`eval/` holds recorded answer envelopes for the Layer 1 decision model
(SPEC §8.3), stamped with the question wording they were recorded
against. The replay harness (`tests/eval_replay.rs`) was removed in
#103; the corpus stays as calibration data for keyed, on-demand runs.
Each file is one JSON envelope named after its case:

- `name` — string, must match the filename.
- `wording_version` — the question wording the answers were recorded
  against (`decision::WORDING_VERSION`). A future replay harness must fail
  with a re-record instruction when this does not match, so threshold tuning
  never replays answers to different question wording.
- `findings` — the Layer 0 findings the answers were recorded against,
  each `{rule_id, severity, confidence, file, line, message}`.
- `answers` — the exact `result.answers` shape consumed by
  `decision::parse_answers` (`needs_human` plus
  `finding_<i>` per-finding choices).
- `expected` — either `{verdict, post_gate}` (verdict is
  `approve`/`request_changes`/`needs_human`; `post_gate` lists the
  surviving findings as `{rule_id, severity}` after drops and
  escalations) or `{error}` with a substring of the expected
  `parse_answers` failure for malformed-envelope cases. A future replay
  harness must pin `Policy::default()` explicitly so a local `furet.toml`
  cannot skew outcomes; it must also stamp `wording_version` on both
  decision-layer metrics JSONL lines so recorded runs group by question
  wording.
