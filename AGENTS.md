# AGENTS.md

## Project overview

furet.sh is a local-first deterministic code review CLI (Rust, edition 2024, single crate `furet-cli` with a lib + a `main.rs`/`review.rs` bin): Layer 0 runs keyless deterministic rules (families `hygiene/`, `wf/`, `sec/`, `parse/`, `num/`) over git diffs and file trees, emitting text/JSON/SARIF reports with exit-code gating; Layer 1 optionally adds one Clef 2 decision-model call (Cloudflare Workers AI) with typed keep/drop/escalate verdicts from a `furet.toml` policy table, degrading to Layer 0 only without keys. Layout: `src/rules/` holds the rule registry and fixture-gated implementations, `src/diff.rs` the git diff targeting, `src/decision.rs` the Clef client, `src/policy.rs` the policy table and gate, `src/report.rs` the renderers, `src/scan.rs` the tree scanner, `src/suppress.rs` the `furet-suppress.toml` acceptance tracking, `src/review.rs` the `review` subcommand. The design spec is `docs/SPEC.md` (§14 tracks deferred work; the spec header's "Naming (resolved)" line records naming decisions).

## Stack & Commands

Rust stable (single crate, no workspace); clap 4 (derive), regex, serde/serde_json, toml 1.0, ureq 3, anyhow.

```sh
# build:  cargo build --release
# test:   cargo test
# lint:   actionlint && zizmor --min-severity medium .github/workflows && cargo clippy --all-targets --profile ci -- -D warnings && cargo fmt --check && cargo deny check advisories licenses && bunx markdownlint-cli2 '**/*.md' && uvx --from 'reuse[charset-normalizer]' reuse lint
# format: cargo fmt
# run:    cargo run -- review --base main   (or scan / rules list / policy validate)
```

## Standards

- GPG sign and DCO sign-off every commit: `git commit -S --signoff -m "type(scope): subject"`.
- Branch from `origin/main`, squash-merge via PR after `CI Result` and `DCO` pass.
- Treat all repositories as public: no secrets, API keys, credentials, or PII.
- Add REUSE SPDX headers (`SPDX-License-Identifier`, `SPDX-FileCopyrightText`) to new source files.
- Pin all GitHub Actions and reusable workflows to full commit SHAs; validate with `actionlint` and `zizmor --min-severity medium`.
- Runner policy: private repos run every job on `oci-arm` only; public repos use `ubuntu-26.04-arm` only.
- Add new check jobs to `CI Result`'s `needs` in `.github/workflows/ci.yml`.
- Verify APIs and versions against installed packages or live docs before citing them.

## Testing

- One happy path and one edge case per behavior; AAA pattern (Arrange, Act, Assert).
- Every rule is fixture-gated: a rule change must pass its positive, negative, and near-miss fixtures in `fixtures/` (see the fixture-gate harness in `tests/`).

## Labels and Milestones

- Prefer Conventional Commits labels (`feat`, `fix`, `docs`, `chore`, `refactor`, `ci`, `test`, `perf`) plus domain (`dependencies`, `security`) and meta labels (`good first issue`, `help wanted`, `duplicate`, `invalid`, `question`, `wontfix`).
- Theme-based milestones with due dates; close a milestone with its last issue and move carry-over to the current quarter.

## Releases

- Crate `furet-cli` is published on crates.io and distributed as prebuilt binaries via GitHub Releases and Homebrew (`clouatre-labs/homebrew-tap`); the release version lives in `Cargo.toml` (single source of truth) and SLSA provenance is shipped via `actions/attest-build-provenance` in `release.yml`.
- Release versions live in `Cargo.toml`; bump and merge before the GitHub release; release tags are immutable. Version bumps must also update the `docs/SPEC.md` header (Version/Status/crates.io line) and, when the release changes rule behavior, the furet rows (version and SHA256 for both platforms) in `clouatre-labs/.github` `tools.lock`; the `doc-versions` CI job enforces the SPEC part. After the release, sync `clouatre-labs/furet-site` (`bun run verify-sync` must pass) and put breaking changes with migration steps at the top of the release notes.

## Do not

- Add dependencies without justification in the PR description.
- Implement features or modify files outside the assigned issue scope.
- Change a rule's behavior without updating its fixture corpus.

## Read before editing

- `CONTRIBUTING.md`: commits, branches, PR flow.
- `docs/REPO-STANDARDS.md`: repo artifact map; runner policy and rulesets live in the [org baseline](https://github.com/clouatre-labs/.github/blob/main/docs/REPO-STANDARDS.md).
- `docs/SPEC.md`: the authoritative design; keep it in sync with any behavior change.
