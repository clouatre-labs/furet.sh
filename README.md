<h1 align="center"><img src="docs/furet-mark.svg" alt="" width="28" height="28" align="absmiddle" /> furet.sh</h1>

<p align="center">
  <a href="https://crates.io/crates/furet-cli"><img alt="crates.io" src="https://img.shields.io/crates/v/furet-cli.svg?style=for-the-badge" height="28"></a>
  <a href="LICENSES/Apache-2.0.txt"><img alt="License" src="https://img.shields.io/badge/License-Apache--2.0-blue.svg?style=for-the-badge" height="28"></a>
  <a href="https://api.reuse.software/info/github.com/clouatre-labs/furet.sh"><img alt="REUSE" src="https://img.shields.io/reuse/compliance/github.com/clouatre-labs/furet.sh?style=for-the-badge" height="28"></a>
  <a href="https://slsa.dev"><img alt="SLSA Level 3" src="https://img.shields.io/badge/SLSA-Level%203-green?style=for-the-badge" height="28"></a>
  <a href="https://www.bestpractices.dev/projects/18721"><img alt="OpenSSF Best Practices" src="https://img.shields.io/cii/level/18721?style=for-the-badge" height="28"></a>
  <a href="https://github.com/clouatre-labs/furet.sh/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/clouatre-labs/furet.sh/actions/workflows/ci.yml/badge.svg?style=for-the-badge" height="28"></a>
</p>

**Local-first deterministic code review, as a CLI.** Layer 0 runs keyless, deterministic rules over git diffs and file trees (exit-code and SARIF friendly); Layer 1 adds one optional decision-model call on top of those findings.

Powered by [Cloudflare's Clef decision model](https://developers.cloudflare.com/workers-ai/models/clef/) via Workers AI — the same judge that backs [decisions-judge-mcp](https://github.com/clouatre-labs/decisions-judge-mcp). The full design lives in [docs/SPEC.md](docs/SPEC.md).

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

See both review scenes act on a seeded fixture (keyless Layer 0; `DEMO_LIVE=1` adds the advisory decision layer):

```sh
bash scripts/demo.sh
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

Exit codes: `0` = clean/approved, `1` = findings at/above `--fail-on` or a `request_changes`/`needs_human` verdict from a config-driven `[risk]` rule (Layer 1 answers are advisory and never gate), `2` = usage or runtime error.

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

`risk_area` (`none`, `money`, `auth`, `ci`, `data`) is classified deterministically from changed paths and added lines. Layer 1 asks `needs_human` (probability) plus one `keep`/`drop`/`escalate` choice per Layer 0 finding; Layer 1 is advisory: its answers are displayed and recorded but never change the findings or the verdict, so the model can never block. Config-driven `[risk]` rules in `furet.toml` (see [docs/SPEC.md](docs/SPEC.md#83-policy-table-furettoml-versioned)) route the verdict deterministically. The CLI surface and `furet.report/v1` JSON are the public contracts; the Rust library is internal and not a stable API.

## Agent Contract

Pass `--output json` on `review` or `scan` for self-contained `furet.report/v1` JSON on stdout: `schema`, `findings`, `summary`; `review` additionally carries the gate fields (`layer`, `risk_area`, `verdict`, `layer1`, and `suppressed` when findings were suppressed).

Exit codes: `0` clean/approved, `1` findings at/above `--fail-on` or a `request_changes`/`needs_human` verdict from a `[risk]` rule (Layer 1 answers are advisory and never gate), `2` usage or runtime error. Self-repair loop: apply each finding's `remediation`, re-run until exit `0`.

The full machine-consumable contract is [docs/SPEC.md](docs/SPEC.md#9-cli-reference) §9.

## Configuration

- **`CLOUDFLARE_API_TOKEN`** / **`CLOUDFLARE_ACCOUNT_ID`** (both required for Layer 1): a missing key, `--no-model`, or a failed/timed-out call (10 s, no retries) degrades the run to Layer 0 only, keeping every finding; the token is never logged. Layer 1 sends redacted added lines, but redaction is best-effort, not a privacy boundary — pass `--no-model` for sensitive repos.
- **`furet.toml`** (optional): policy table, first found wins (`--policy` > repo-root > built-in defaults; see [docs/SPEC.md](docs/SPEC.md#83-policy-table-furettoml-versioned)); live examples at [furet.sh/policy](https://furet.sh/policy).
- **`[environments]` in `furet.toml`** (optional): protected-environment inventory for `wf/env-mismatch`; see SPEC §10.
- **`furet-suppress.toml`** (optional): accepted findings filtered by `review` and `scan`; `--record` adds the run's findings; secrets are never suppressible; a corrupt file fails both commands with exit 2 (see [docs/SPEC.md](docs/SPEC.md#10-configuration)).
- **Run log** (always on, best-effort): every `review` run appends one JSONL row to the XDG state dir; field list in SPEC §10.1.

## Run in CI

Download a release tarball, verify its `.sha256` sidecar, run `furet review`, and upload the SARIF to Code Scanning: pin `VERSION` to a release and set the `CLOUDFLARE_API_TOKEN`/`CLOUDFLARE_ACCOUNT_ID` secrets as step `env` to enable the decision layer (keyless by default).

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
          VERSION: 0.6.1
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

`furet review` exits `1` when findings meet the `--fail-on` threshold or a config-driven `[risk]` rule yields a `request_changes`/`needs_human` verdict, which fails the step; the model's answers are advisory and never gate; set `continue-on-error: true` for advisory mode. Because `furet-suppress.toml` and `furet.toml` are read from the PR head, a PR could suppress its own findings: pass `--no-suppress` and an explicit `--fail-on` in CI and protect both files with CODEOWNERS (see [docs/SPEC.md](docs/SPEC.md#11-integration)).

## Rules

Twelve rules across five families, each with positive, negative, and near-miss fixtures in [`fixtures/`](fixtures/):

- **`hygiene/`**: oversize and generated files; `review` flags a text file over 400 lines only when the change creates it or pushes it past the threshold
- **`wf/`**: GitHub Actions workflow security and hygiene, including removal of permissions blocks in diffs
- **`sec/`**: secret and token detection, output redacted; test/fixture/eval-data paths (component-exact `tests`, `fixtures`, `lots`) are exempt by design — see [docs/SPEC.md](docs/SPEC.md#10-configuration)
- **`parse/`**: fail-open parsing and permissive defaults
- **`num/`**: numeric pitfalls

```sh
furet rules list    # registry with metadata
cargo test          # fixture-gate harness validates every rule against its corpus
```

## Evaluation

Furet complements whole-repo analysis tools rather than replacing them: Semgrep and CodeQL detect code patterns across the entire repository, Gitleaks scans repository history for secrets, and actionlint lints workflow files, while furet decides whether a diff's findings should block a pull request. Workflow and secret finding classes are delegated to specialized external tools (zizmor/actionlint and Betterleaks) rather than restated as Furet rules; see [docs/SPEC.md](docs/SPEC.md) and the delegated-sweep table in [fixtures/README.md](fixtures/README.md).

Measured figures from the evaluation protocol described in the [recall matrix post](https://clouatre.ca/experiments/furet-eval-recall-matrix/):

| Figure | Reading | Scope |
| --- | --- | --- |
| Layer-0 whole-run latency | median 14 ms, max 19 ms | furet 0.5.6, 33 runs, recorded 2026-12-25/26 |
| Decision-layer latency | whole-run median 732 ms with the layer on vs 44 ms skipped (0.5.6 telemetry rows, n=5 vs n=31; 27 of 1,868 all-versions runs engaged the layer) | furet 0.5.6 local telemetry, 2026-12-22 to 26; the Clef call adds roughly 0.7 s |
| Trap recall | 0/7 on 0.5.4, 7/7 on 0.5.5, parity 7/7 on 0.5.6, zero false fires on 10/10 signal probes | pre-registered trap census, recorded 2026-12-25/26 |
| Decision drift | frozen-envelope replay reproduced 1/7 envelopes (2026-12-25); repeat lot re-ran each envelope 7 times, 6 of 7 flipped on every repeat, finding-drop stable (2026-12-26) | single machine |

These figures are dated readings from a pre-registered trap census on a single machine, not false positive or false negative rates on labeled real-world diffs; plausible false positives surface as suggestions and never gate.

## Development

```sh
cargo build
cargo test                                              # unit + fixture-gate tests
cargo clippy --all-targets --profile ci -- -D warnings  # lint gate, as in CI
cargo fmt --check
```

Agent guidance lives in [AGENTS.md](AGENTS.md); contribution flow (Conventional Commits, GPG signature, DCO sign-off, REUSE SPDX headers) in [CONTRIBUTING.md](CONTRIBUTING.md). Issue templates, PR template, labels, and squash-only merge settings are inherited from `clouatre-labs/.github`; see [docs/REPO-STANDARDS.md](docs/REPO-STANDARDS.md) for the artifact map and the link to the org-wide baseline.

## License

Apache-2.0, see [LICENSE](LICENSE).
