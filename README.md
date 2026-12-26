<h1 align="center"><img src="docs/furet-mark.svg" alt="" width="28" height="28" align="absmiddle" /> furet.sh</h1>

<p align="center">
  <a href="LICENSES/Apache-2.0.txt"><img alt="License" src="https://img.shields.io/badge/License-Apache--2.0-blue.svg?style=for-the-badge" height="28"></a>
  <a href="https://api.reuse.software/info/github.com/clouatre-labs/furet.sh"><img alt="REUSE" src="https://img.shields.io/reuse/compliance/github.com/clouatre-labs/furet.sh?style=for-the-badge" height="28"></a>
  <a href="https://slsa.dev"><img alt="SLSA Level 3" src="https://img.shields.io/badge/SLSA-Level%203-green?style=for-the-badge" height="28"></a>
  <a href="https://www.bestpractices.dev/projects/18721"><img alt="OpenSSF Best Practices" src="https://img.shields.io/cii/level/18721?style=for-the-badge" height="28"></a>
  <a href="https://github.com/DavidAnson/markdownlint"><img alt="Markdown Lint" src="https://img.shields.io/badge/Markdown-Lint-lightgrey.svg?style=for-the-badge&logo=markdown" height="28"></a>
  <a href="https://conventionalcommits.org"><img alt="Conventional Commits" src="https://img.shields.io/badge/Conventional%20Commits-1.0.0-yellow.svg?style=for-the-badge" height="28"></a>
</p>

**Local-first deterministic code review, as a CLI.** Layer 0 runs keyless, deterministic rules over git diffs and file trees (exit-code and SARIF friendly); Layer 1 adds one optional decision-model call on top of those findings.

Powered by [Cloudflare's Clef decision model](https://developers.cloudflare.com/workers-ai/models/clef/) via Workers AI — the same judge that backs [decisions-judge-mcp](https://github.com/clouatre-labs/decisions-judge-mcp). The full design lives in [docs/SPEC.md](docs/SPEC.md).

## Demo

![furet demo](docs/demo.gif)

Scene 1: Layer 0 runs deterministic rules over a `main...HEAD` diff — keyless and offline. Scene 2: the same review with Layer 1 on — one decision-model call that returns a gate verdict (`NEEDS_HUMAN` here). See [CONTRIBUTING.md](CONTRIBUTING.md) to regenerate the demo.

## Install

From [crates.io](https://crates.io/crates/furet-cli) (requires a stable Rust toolchain):

```sh
cargo install furet-cli
```

Releases are tag-driven: bump `Cargo.toml` in a PR, then `git tag -s vX.Y.Z` on `main`; the release workflow builds the binaries, attests their SLSA provenance, creates the GitHub Release, publishes to crates.io via trusted publishing, updates the Homebrew formula (`brew install clouatre-labs/tap/furet`), and notifies furet-site, whose Drift Check stays red until the site is synced in a PR.

## Quickstart

Build from source:

```sh
cargo build --release
```

Review the working tree (or `--base main` for a PR-style `main...HEAD` diff; Layer 0 always runs, Layer 1 when keys are set):

```sh
furet review --base main
```

Scan a whole tree keylessly and emit SARIF or JSON:

```sh
furet scan --output sarif . > furet.sarif
furet scan --output json .
```

List the registered rules and inspect the effective policy:

```sh
furet rules list
furet policy validate
```

Exit codes: `0` = clean/approved, `1` = findings at/above `--fail-on` or `request_changes`/`needs_human`, `2` = usage or runtime error.

## Example

```sh
$ furet review --base main
decision layer: on — diff sent to Cloudflare Workers AI
issue  wf/missing-permission  .github/workflows/release.yml:24
  workflow runs `gh` commands implying write scopes but declares no permissions block granting them; the GITHUB_TOKEN falls back to the default (often too broad) policy
  fix: see the linked authority for the recommended fix
suggestion  parse/fail-open-cast  src/config.ts:41
  parsing failure silently produces a default: this line falls back to an unchecked nullish default cast (the `??` default is not proven safe for this input)
  fix: handle the parse failure explicitly (propagate, reject, or log) instead of silently defaulting

2 finding(s): issue=1, suggestion=1
Decision: risk_area=ci · needs_human=0.12 → verdict: APPROVE
```

`risk_area` (`none`, `money`, `auth`, `ci`, `data`) is classified deterministically from changed paths and added lines. Layer 1 asks `needs_human` (probability) plus one `keep`/`drop`/`escalate` choice per Layer 0 finding; `[risk]` rules and `[gate] needs_human_threshold` in `furet.toml` (see [docs/SPEC.md](docs/SPEC.md#83-policy-table-furettoml-versioned)) route the verdict. The CLI surface and `furet.report/v1` JSON are the public contracts; the Rust library is internal and not a stable API.

## Agent Contract

Pass `--output json` on `review` or `scan` for self-contained `furet.report/v1` JSON on stdout (no prose prefix or suffix):

- **Envelope fields:** `schema` (`"furet.report/v1"`), `findings` (each with `rule_id`, `severity`, `confidence`, `file`, `line`, `message`, `remediation`, `authority`, `origin`), and `summary` (`total`, `by_severity`).
- **Review gate fields** (omitted on `scan`): `layer` (`"deterministic"` or `"decision"`), `risk_area`, `verdict` (`"approve"`, `"request_changes"`, or `"needs_human"`), `needs_human` (present when Layer 1 ran), `layer1` (`status`: `"ran"`, `"failed"`, or `"skipped"`; `rejected_drops`), and `suppressed` (present when > 0).
- **Exit codes:** `0` clean or `approve` below `--fail-on`; `1` findings at/above `--fail-on`, or `verdict` is `request_changes` / `needs_human`; `2` usage or runtime error.
- **Self-repair loop:** run `furet review --output json`, apply fixes from each finding's `remediation`, and re-run until exit `0`; stop and escalate if `verdict` is `needs_human`.

## Configuration

- **`CLOUDFLARE_API_TOKEN`** / **`CLOUDFLARE_ACCOUNT_ID`** (optional, both required for Layer 1): when either is missing, when `--no-model` is passed, or when the call fails or times out (10 s, no retries), the run degrades to Layer 0 only and keeps every finding. The text header states which layer ran (`decision layer: on — diff sent to Cloudflare Workers AI`, `decision layer: skipped (<reason>)` with `no key`, `--no-model` or `no findings`, or `decision layer: failed (<reason>)`); the token is never logged. Layer 1 sends redacted added lines; redaction is best-effort, not a privacy boundary, so pass `--no-model` for sensitive repos.
- **`furet.toml`** (optional): policy table plus `[environments]` protected-environment inventory, first found wins (`--policy` > repo-root `furet.toml` > built-in defaults; see [docs/SPEC.md](docs/SPEC.md#83-policy-table-furettoml-versioned)).
- **`[environments]` in `furet.toml`** (optional): protected environment inventory for `wf/env-mismatch` (missing or empty table is a no-op; a wrong type or unknown key exits 2):

  ```toml
  [environments]
  protected = ["production"]
  ```

- **`furet-suppress.toml`** (optional): accepted findings for `review`; `furet review --record` adds the run's findings, and later runs filter them out, counting them in the JSON `suppressed` field and the SARIF run property `suppressed`. `sec/hardcoded-secret` findings are never recorded or suppressed: remove the secret and rotate it (see [docs/SPEC.md](docs/SPEC.md#10-configuration)).
- **Run log** (always on, best-effort): every `review` run appends one JSONL row to `${XDG_STATE_HOME:-$HOME/.local/state}/furet/<hostname>.jsonl` with `timestamp`, `ts`, `repo`, `base`, `exit_code`, `decision_layer` (`on`/`skipped`/`failed`), `decision_layer_reason`, per-severity `findings`, `fail_on`, `version`, `duration_ms` (milliseconds from process start to the row's append, so exit-2 environment-error rows carry a duration too), the gate `verdict` (`approve`/`request_changes`/`needs_human`, `none` before the gate), and `exit_class` (`gate`/`usage`/`environment`); a logging failure never changes the run's exit code, findings, or stdout.

## CI self-scan

This repository's CI runs a `Furet Scan` job: it builds the release binary and runs `furet scan --fail-on issue --exclude fixtures .` over the repo itself.

## Run in CI

Download a release tarball, verify its `.sha256` sidecar, run `furet review`, and upload the SARIF to Code Scanning. Pin `VERSION` to a release; set the `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` secrets as step `env` to enable the decision layer (keyless by default).

```yaml
name: furet review
on:
  pull_request:
permissions: {}
jobs:
  review:
    runs-on: ubuntu-26.04-arm
    permissions:
      contents: read
      security-events: write # upload-sarif
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
          fetch-depth: 0
      - name: furet review
        env:
          VERSION: 0.5.0
          BASE: origin/${{ github.base_ref }}
        run: |
          asset="furet-${VERSION}-aarch64-unknown-linux-gnu.tar.gz"
          url="https://github.com/clouatre-labs/furet.sh/releases/download/v${VERSION}/${asset}"
          (cd "$RUNNER_TEMP" && curl -fsSLO "$url" && curl -fsSLO "$url.sha256" \
            && sha256sum -c "$asset.sha256" && tar -xzf "$asset")
          "$RUNNER_TEMP/furet-aarch64-unknown-linux-gnu/furet" review --base "$BASE" \
            --no-suppress --fail-on warning --output sarif > furet.sarif
      - uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7
        if: always()
        with:
          sarif_file: furet.sarif
```

`furet review` exits `1` when findings meet the `--fail-on` threshold or the verdict is `request_changes`/`needs_human`, which fails the step; set `continue-on-error: true` on it for advisory mode.

On pull requests, `furet-suppress.toml` and `furet.toml` are read from the PR head, so a PR could suppress its own findings or loosen the policy. Pass `--no-suppress` and an explicit `--fail-on` in CI, and protect both files with CODEOWNERS.

## Rules

Twelve rules across five families, each with positive, negative, and near-miss fixtures in [`fixtures/`](fixtures/):

- **`hygiene/`**: oversize and generated files
- **`wf/`**: GitHub Actions workflow security and hygiene, including removal of permissions blocks in diffs
- **`sec/`**: secret and token detection, output redacted
- **`parse/`**: fail-open parsing and permissive defaults
- **`num/`**: numeric pitfalls

```sh
furet rules list    # registry with metadata
cargo test          # fixture-gate harness validates every rule against its corpus
```

## Development

```sh
cargo build
cargo test                                  # unit + fixture-gate tests
cargo clippy --all-targets --profile ci -- -D warnings  # lint gate, as in CI
cargo fmt --check
```

Agent guidance lives in [AGENTS.md](AGENTS.md); contribution flow (Conventional Commits, GPG signature, DCO sign-off, REUSE SPDX headers) in [CONTRIBUTING.md](CONTRIBUTING.md). Issue templates, PR template, labels, and squash-only merge settings are inherited from `clouatre-labs/.github`; see [docs/REPO-STANDARDS.md](docs/REPO-STANDARDS.md) for the artifact map and the link to the org-wide baseline.

## License

Apache-2.0, see [LICENSE](LICENSE).
