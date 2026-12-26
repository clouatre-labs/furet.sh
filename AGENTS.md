# AGENTS.md

## Project overview

furet.sh is a local-first deterministic code review CLI (Rust, edition 2024, single crate `furet-cli` with a lib + a `main.rs`/`review.rs` bin): Layer 0 runs keyless deterministic rules (families `hygiene/`, `wf/`, `sec/`, `parse/`, `num/`) over git diffs and file trees, emitting text/JSON/SARIF reports with exit-code gating; Layer 1 optionally adds one Clef 2 decision-model call (Cloudflare Workers AI) with typed keep/drop/escalate verdicts from a `furet.toml` policy table, degrading to Layer 0 only without keys.

`src/rules/` holds the rule registry and fixture-gated implementations; `src/diff/` the git diff targeting, `src/decision/` the Clef client, `src/policy/` the policy table and gate (directories since the module split). The full crate tree is in `docs/SPEC.md` §6 (Architecture); the design spec is `docs/SPEC.md` (§14 tracks deferred work; the spec header's "Naming (resolved)" line records naming decisions).

## Stack & Commands

Rust stable (single crate, no workspace); clap 4 (derive), regex, serde/serde_json, toml 1.0, ureq 3, anyhow. Release version lives in `Cargo.toml` (single source of truth).

```sh
# build:  cargo build --release
# test:   cargo test
# lint:   actionlint && zizmor --min-severity medium .github/workflows && cargo clippy --all-targets --profile ci -- -D warnings && cargo fmt --check && cargo deny check advisories licenses && bunx markdownlint-cli2 '**/*.md' && uvx --from 'reuse[charset-normalizer]' reuse lint
# format: cargo fmt
# run:    cargo run -- review --base main   (or scan / rules list / policy validate)
```

## Standards

- Contribution flow (Conventional Commits, GPG/DCO signing, squash-merge, REUSE headers) lives in `CONTRIBUTING.md`.
- Treat all repositories as public: no secrets, API keys, credentials, or PII.
- Pin all GitHub Actions and reusable workflows to full commit SHAs; validate with `actionlint` and `zizmor --min-severity medium`.
- Runner policy: private repos run every job on `oci-arm` only; public repos use `ubuntu-26.04-arm` only.
- Add new check jobs to `CI Result`'s `needs` in `.github/workflows/ci.yml`.

## Testing

- One happy path and one edge case per behavior; AAA pattern (Arrange, Act, Assert).
- Every rule is fixture-gated: a rule change must pass its positive, negative, and near-miss fixtures in `fixtures/` (see the fixture-gate harness in `tests/`).

## Do not

- Add dependencies without justification in the PR description.
- Implement features or modify files outside the assigned issue scope.
- Change a rule's behavior without updating its fixture corpus.

## Read before editing

- `CONTRIBUTING.md`: commits, branches, PR flow; its Releases section is the release flow (version bump, tag, distribution).
- `docs/REPO-STANDARDS.md`: repo artifact map; runner policy and rulesets live in the [org baseline](https://github.com/clouatre-labs/.github/blob/main/docs/REPO-STANDARDS.md).
- `docs/SPEC.md`: the authoritative design; keep it in sync with any behavior change.

## Issues and pull requests

Before writing an issue or PR body, run `gh repo view --json issueTemplates,pullRequestTemplates` and fill in every heading of the matching template. Templates are inherited from [clouatre-labs/.github](https://github.com/clouatre-labs/.github), so this repo has no copies.
