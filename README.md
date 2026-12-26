<h1 align="center"><img src="docs/furet-mark.svg" alt="" width="28" height="28" align="absmiddle" /> furet.sh</h1>

<p align="center">
  <a href="https://crates.io/crates/furet-cli"><img alt="crates.io" src="https://img.shields.io/crates/v/furet-cli.svg?style=for-the-badge" height="28"></a>
  <a href="LICENSES/Apache-2.0.txt"><img alt="License" src="https://img.shields.io/badge/License-Apache--2.0-blue.svg?style=for-the-badge" height="28"></a>
  <a href="https://api.reuse.software/info/github.com/clouatre-labs/furet.sh"><img alt="REUSE" src="https://img.shields.io/reuse/compliance/github.com/clouatre-labs/furet.sh?style=for-the-badge" height="28"></a>
  <a href="https://slsa.dev"><img alt="SLSA Level 3" src="https://img.shields.io/badge/SLSA-Level%203-green?style=for-the-badge" height="28"></a>
  <a href="https://www.bestpractices.dev/projects/18721"><img alt="OpenSSF Best Practices" src="https://img.shields.io/cii/level/18721?style=for-the-badge" height="28"></a>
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

Releases are tag-driven from `main`; the release workflow builds prebuilt binaries with SLSA provenance, publishes to crates.io, and updates Homebrew (`brew install clouatre-labs/tap/furet`). The maintainer release flow lives in [CONTRIBUTING.md](CONTRIBUTING.md).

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

Pass `--output json` on `review` or `scan` for self-contained `furet.report/v1` JSON on stdout: `schema`, `findings`, `summary`; `review` additionally carries the gate fields (`layer`, `risk_area`, `verdict`, `layer1`, and `suppressed` when findings were suppressed).

Exit codes: `0` clean/approved, `1` findings at/above `--fail-on` or verdict `request_changes`/`needs_human`, `2` usage or runtime error. Self-repair loop: apply each finding's `remediation`, re-run until exit `0`; stop and escalate if the verdict is `needs_human`.

The full machine-consumable contract is [docs/SPEC.md](docs/SPEC.md#9-cli-reference) §9.

## Configuration

- **`CLOUDFLARE_API_TOKEN`** / **`CLOUDFLARE_ACCOUNT_ID`** (both required for Layer 1): a missing key, `--no-model`, or a failed/timed-out call (10 s, no retries) degrades the run to Layer 0 only, keeping every finding; the token is never logged. Layer 1 sends redacted added lines, but redaction is best-effort, not a privacy boundary — pass `--no-model` for sensitive repos.
- **`furet.toml`** (optional): policy table, first found wins (`--policy` > repo-root > built-in defaults; see [docs/SPEC.md](docs/SPEC.md#83-policy-table-furettoml-versioned)); a fully commented starting point ships at [examples/furet.toml](examples/furet.toml).
- **`[environments]` in `furet.toml`** (optional): protected-environment inventory for `wf/env-mismatch`; see SPEC §10.
- **`furet-suppress.toml`** (optional): accepted findings filtered by `review`; `--record` adds the run's findings; secrets are never suppressible (see [docs/SPEC.md](docs/SPEC.md#10-configuration)).
- **Run log** (always on, best-effort): every `review` run appends one JSONL row to the XDG state dir; field list in SPEC §10.1.

## Run in CI

This repository's CI dogfoods furet: a `Furet Scan` job builds the release binary and runs `furet scan --fail-on issue --exclude fixtures .` over the repo itself. For your own workflows, download a release tarball, verify its `.sha256` sidecar, run `furet review`, and upload the SARIF to Code Scanning. Pin `VERSION` to a release; set the `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` secrets as step `env` to enable the decision layer (keyless by default).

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
          VERSION: 0.5.6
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

`furet review` exits `1` when findings meet the `--fail-on` threshold or the verdict is `request_changes`/`needs_human`, which fails the step; set `continue-on-error: true` for advisory mode. On pull requests, `furet-suppress.toml` and `furet.toml` are read from the PR head, so a PR could suppress its own findings or loosen the policy: pass `--no-suppress` and an explicit `--fail-on` in CI, and protect both files with CODEOWNERS (see [docs/SPEC.md](docs/SPEC.md#11-integration)).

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
