<h1 align="center"><img src="docs/furet-mark.svg" alt="" width="28" height="28" align="absmiddle" /> furet.sh</h1>

<p align="center">
  <a href="https://crates.io/crates/furet-cli"><img alt="crates.io" src="https://img.shields.io/crates/v/furet-cli.svg?style=for-the-badge" height="28"></a>
  <a href="LICENSES/Apache-2.0.txt"><img alt="License" src="https://img.shields.io/badge/License-Apache--2.0-blue.svg?style=for-the-badge" height="28"></a>
  <a href="https://api.reuse.software/info/github.com/clouatre-labs/furet.sh"><img alt="REUSE" src="https://img.shields.io/reuse/compliance/github.com/clouatre-labs/furet.sh?style=for-the-badge" height="28"></a>
  <a href="https://slsa.dev"><img alt="SLSA Level 3" src="https://img.shields.io/badge/SLSA-Level%203-green?style=for-the-badge" height="28"></a>
  <a href="https://www.bestpractices.dev/projects/18721"><img alt="OpenSSF Best Practices" src="https://img.shields.io/cii/level/18721?style=for-the-badge" height="28"></a>
</p>

**Local-first deterministic code review, as a CLI.** Layer 0 runs keyless rules over git diffs and file trees, with exit codes and SARIF for CI. Layer 1 optionally adds one advisory call to [Cloudflare's Clef 2 decision model](https://developers.cloudflare.com/workers-ai/models/clef-2/) on top of those findings; it never changes the findings or the verdict.

Rules, CLI, and policy docs live at [furet.sh](https://furet.sh); the design lives in [docs/SPEC.md](docs/SPEC.md).

## Install

```sh
brew install clouatre-labs/tap/furet
cargo install furet-cli    # from crates.io, needs stable Rust
```

[GitHub Releases](https://github.com/clouatre-labs/furet.sh/releases) carry prebuilt binaries with SHA-256 sidecars and SLSA build provenance.

## Quickstart

```sh
furet review                                   # uncommitted changes, tracked files only
furet review --base main                       # PR-style main...HEAD diff
furet scan --output sarif . > furet.sarif      # whole tree, Layer 0 only
furet rules list                               # registered rules
furet policy validate                          # effective policy
```

Exit codes: `0` clean or approved, `1` findings at or above `--fail-on` (default `issue`) or a `request_changes`/`needs_human` verdict from a `[risk]` rule, `2` usage or runtime error.

## Example

```text
$ furet review --base main
decision layer: skipped (no key)
issue  wf/missing-permission  .github/workflows/release.yml:9
  workflow runs `gh` commands implying write scopes but declares no permissions block granting them; the GITHUB_TOKEN falls back to the default (often too broad) policy
  fix: see the linked authority for the recommended fix
suggestion  parse/fail-open-cast  src/config.ts:2
  parsing failure silently produces a default: this line falls back to an unchecked nullish default cast (the `??` default is not proven safe for this input)
  fix: handle the parse failure explicitly (propagate, reject, or log) instead of silently defaulting

2 finding(s): issue=1, suggestion=1
```

Reproduce it from a clone with `cargo build --release && bash scripts/demo.sh`. With Layer 1 on, the report ends with the model's `needs_human` probability and the verdict, plus the minimum choice margin (`min_margin`) when one was recorded.

## Rules

Each rule has positive, negative, and near-miss fixtures in [`fixtures/`](fixtures/). The [rule reference](https://furet.sh/rules) documents every rule.

- **`hygiene/`**: oversize and generated files
- **`wf/`**: GitHub Actions permissions, triggers, schedules, and environments
- **`sec/`**: hardcoded secrets, redacted in output
- **`parse/`**: fail-open parsing and permissive defaults
- **`num/`**: out-of-range percentages and suspicious magnitudes

Furet decides whether a diff should block a merge; it complements broader analyzers such as Semgrep, CodeQL, zizmor, and Betterleaks, and leaves some workflow and secret classes to them ([SPEC §7](docs/SPEC.md#7-layer-0--deterministic-findings-engine)). The [recall matrix post](https://clouatre.ca/experiments/furet-eval-recall-matrix/) reports measured recall on a single-machine trap census.

## Configuration

Furet needs no configuration. Optional inputs, detailed in [SPEC §10](docs/SPEC.md#10-configuration):

- **`CLOUDFLARE_API_TOKEN`** and **`CLOUDFLARE_ACCOUNT_ID`** enable Layer 1. A missing key, `--no-model`, or a failed call leaves the Layer 0 result intact.
- **`furet.toml`** sets the failing severity, `[risk]` verdicts by changed area, and the `[environments]` inventory ([examples](https://furet.sh/policy)).
- **`furet-suppress.toml`** holds accepted findings; `furet review --record` writes it. Secrets are never suppressible.

Layer 1 sends file paths, hunk headers, findings, and redacted added lines to Cloudflare. Redaction is best-effort, not a privacy boundary: pass `--no-model` for sensitive repos. Each `review` also appends a row without code or file paths to a [local run log](docs/SPEC.md#101-telemetry-run-log).

## Agent Contract

`--output json` on `review` or `scan` prints one self-contained `furet.report/v1` document on stdout ([SPEC §9](docs/SPEC.md#9-cli-reference)). To self-repair, `git add` new files (untracked files are not reviewed), run `furet review --output json`, fix each finding using its `message`, `remediation`, and `authority`, and repeat until exit `0`.

The CLI and `furet.report/v1` are the public contracts; the Rust library is internal.

## Run in CI

This workflow verifies the release checksum, reviews the pull request without keys, and uploads SARIF to Code Scanning. Set the two Cloudflare secrets as step `env` to add Layer 1.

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
      - name: Check out the repository
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with: { persist-credentials: false, fetch-depth: 0 }
      - name: furet review
        env:
          VERSION: X.Y.Z # a release version, without the leading v
        run: |
          asset="furet-${VERSION}-aarch64-unknown-linux-gnu.tar.gz"
          url="https://github.com/clouatre-labs/furet.sh/releases/download"
          url="$url/v${VERSION}/${asset}"
          (cd "$RUNNER_TEMP" && curl -fsSLO "$url" && curl -fsSLO "$url.sha256" \
            && sha256sum -c "$asset.sha256" && tar -xzf "$asset")
          "$RUNNER_TEMP/furet-aarch64-unknown-linux-gnu/furet" review \
            --base "origin/${{ github.base_ref }}" \
            --no-suppress --fail-on warning --output sarif > furet.sarif
      - name: Upload SARIF to Code Scanning
        uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7
        if: always()
        with: { sarif_file: furet.sarif }
```

Exit `1` fails the step; set `continue-on-error: true` to report only. A pull request can edit its own `furet.toml` and `furet-suppress.toml`, so keep `--no-suppress` and an explicit `--fail-on`, and protect both files with CODEOWNERS ([SPEC §11](docs/SPEC.md#11-integration)).

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, checks, and the release flow, and [AGENTS.md](AGENTS.md) for agent guidance.

## License

Apache-2.0, see [LICENSE](LICENSE).
