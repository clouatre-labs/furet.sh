<h1 align="center">furet.sh</h1>

<p align="center">
  <a href="LICENSES/Apache-2.0.txt"><img alt="License" src="https://img.shields.io/badge/License-Apache--2.0-blue.svg?style=for-the-badge" height="28"></a>
  <a href="https://api.reuse.software/info/github.com/clouatre-labs/furet.sh"><img alt="REUSE" src="https://img.shields.io/reuse/compliance/github.com/clouatre-labs/furet.sh?style=for-the-badge" height="28"></a>
  <a href="https://github.com/DavidAnson/markdownlint"><img alt="Markdown Lint" src="https://img.shields.io/badge/Markdown-Lint-lightgrey.svg?style=for-the-badge&logo=markdown" height="28"></a>
  <a href="https://conventionalcommits.org"><img alt="Conventional Commits" src="https://img.shields.io/badge/Conventional%20Commits-1.0.0-yellow.svg?style=for-the-badge" height="28"></a>
</p>

**Local-first deterministic code review, as a CLI.** Layer 0 runs keyless, deterministic rules over git diffs and file trees (exit-code and SARIF friendly); Layer 1 adds one optional decision-model call on top of those findings.

Powered by [Cloudflare's Clef decision model](https://developers.cloudflare.com/workers-ai/models/clef/) via Workers AI — the same judge that backs [decisions-judge-mcp](https://github.com/clouatre-labs/decisions-judge-mcp). The full design lives in [docs/SPEC.md](docs/SPEC.md).

## Install

Homebrew (builds from the v0.1.0 tag):

```sh
brew install clouatre-labs/tap/furet
```

Or from a Rust toolchain:

```sh
cargo install furet-cli
```

Releases are tag-driven: bump `Cargo.toml` in a PR, then `git tag -s vX.Y.Z` on `main` — the release workflow publishes to crates.io via trusted publishing and creates the GitHub Release.

## Quickstart

Requires a Rust toolchain (stable). Build from source:

```sh
cargo build --release
```

Review the working tree against `main` (Layer 0 always; Layer 1 when keys are set):

```sh
furet review --base main
```

Scan a whole tree keylessly and emit SARIF:

```sh
furet scan . --sarif-output furet.sarif
```

List the registered rules and inspect the effective policy:

```sh
furet rules list
furet policy validate
```

Exit codes: `0` = clean, `1` = findings at/above `--fail-on`, `2` = usage or environment error.

## Example

```sh
$ furet review --base main
Decision: risk_area=supply_chain (0.87) · impact_severity=moderate (0.61) · needs_human=0.04 → verdict: APPROVE

warning  wf/todo-leftover  src/report.rs:41
  TODO left in changed code
  fix: resolve or track the TODO before merging

2 finding(s): warning=1, suggestion=1
```

Layer 1 asks typed questions (risk area, needs-human, impact severity, blocker confirmation, plus one keep/drop/escalate question per Layer 0 finding) and returns probabilities; verdicts and thresholds come from the policy table (`furet.toml`, see SPEC §8.3). Gate routing follows the model's explicit choice: a drop choice drops the finding, an escalate choice raises it one severity step (capped at issue), and a keep choice leaves it unchanged; `blocker_confirm` at/above `[gate] escalate_threshold` also escalates.

## Configuration

- **`CLOUDFLARE_API_TOKEN`** / **`CLOUDFLARE_ACCOUNT_ID`** (optional, both required for Layer 1): when either is missing, when `--no-model` is passed, or when the call fails or times out (10 s, no retries), the run degrades to Layer 0 only and keeps every finding. The report header states which layer saw what (`decision layer: skipped (no key)` vs `decision layer: on — diff sent to Cloudflare Workers AI`); the token is never logged.
- **`furet.toml`** (optional): policy table with precedence (CLI `--policy` > repo root > built-in defaults). See SPEC §8.3.

## Posting to a PR

```sh
furet review --base main --post --pr 42
```

Posts the report as a PR comment via `gh pr comment` (requires the `gh` CLI authenticated on the repo). Posting is explicit opt-in — nothing posts on its own — and a posting failure is a warning, never an exit-code change.

## CI self-scan

This repository's CI runs a `Furet Scan` job: it builds the release binary, runs `furet scan --fail-on issue` over the repo itself (fixtures excluded), and uploads the SARIF as a workflow artifact.

## Rules

Eleven rules across five families, each with positive, negative, and near-miss fixtures in [`fixtures/`](fixtures/):

- **`hygiene/`** — oversize and generated files
- **`wf/`** — workflow leftovers
- **`sec/`** — secret and token detection, output redacted
- **`parse/`** — syntax and parse hazards
- **`num/`** — numeric pitfalls

```sh
furet rules list    # registry with metadata
cargo test          # fixture-gate harness validates every rule against its corpus
```

## Development

```sh
cargo build
cargo test                                  # unit + fixture-gate tests
cargo clippy --profile ci -- -D warnings    # lint gate, as in CI
cargo fmt --check
```

Agent guidance lives in [AGENTS.md](AGENTS.md); contribution flow (Conventional Commits, GPG signature, DCO sign-off, REUSE SPDX headers) in [CONTRIBUTING.md](CONTRIBUTING.md). Issue templates, PR template, labels, and squash-only merge settings are inherited from `clouatre-labs/.github`; see [docs/REPO-STANDARDS.md](docs/REPO-STANDARDS.md) for the artifact map, runner policy, and golden workflow pins.

## License

Apache-2.0, see [LICENSE](LICENSE).
