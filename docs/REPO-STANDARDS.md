# Repository Standards

The org-wide baseline lives in [`clouatre-labs/.github`](https://github.com/clouatre-labs/.github/blob/main/docs/REPO-STANDARDS.md) and covers the runner policy, branch protection, golden workflows, and shared decisions. This file records only what is specific to this repository.

## Artifacts

| Artifact | Purpose | Source |
|---|---|---|
| `.github/workflows/ci.yml` | Required check `CI Result`; calls golden `lint-commits` and `security-lint` (Betterleaks secret scan, zizmor, REUSE, markdownlint, cargo-deny, runner-policy), plus the Rust, coverage, self-scan, and doc-versions jobs | golden callers |
| `.github/workflows/release.yml` | Release automation | repo |
| `.github/workflows/fuzz.yml` | Weekly cargo-fuzz run of `fuzz/fuzz_targets/parse_diff.rs` | repo |
| `.github/workflows/eval-drift.yml` | Weekly Clef-2 live replay of `fixtures/eval/` (`examples/eval-drift.rs`) | repo |
| `.github/actionlint.yaml` | Declares `oci-arm` to `actionlint` | repo |
| `.github/CODEOWNERS` | `@clouatre-labs/maintainers` on all paths; `@clouatre-labs/security-reviewers` on `.github/workflows/` | org standard |
| `REUSE.toml`, `LICENSES/Apache-2.0.txt` | REUSE 3.2 licensing for repo metadata; new source files carry SPDX headers | repo |
| `.github/renovate.json` | Renovate config extending the org preset `local>clouatre-labs/.github//default` | org preset |
| `.github/zizmor.yml` | Zizmor suppressions (`ref-version-mismatch`, `stale-action-refs` for `ci.yml`) | repo |
| `.commitlintrc.yml`, `.markdownlint.jsonc` | Commitlint and markdownlint rules read by golden workflows | repo |

## Decisions

- **Non-SARIF `security-lint.yml` inside `ci.yml`.** Calling `security-lint.yml` inside `ci.yml` works on both public and private repos without Code Security setup, runs `runner-policy`, eliminates separate stub workflows, and keeps every ruleset down to one check name (`CI Result`).
- **Org-inherited issue and PR templates.** Public `clouatre-labs/.github` provides default issue templates and `PULL_REQUEST_TEMPLATE.md` to every org repo (public and private).
- **Scoped `.github/zizmor.yml`.** Ignores `ref-version-mismatch` and `stale-action-refs` for `ci.yml` only; all other zizmor audits run with zero suppressions at `--min-severity medium`.

## Local verification

`actionlint && zizmor --min-severity medium .github/workflows && bunx markdownlint-cli2 '**/*.md' && uvx --from 'reuse[charset-normalizer]' reuse lint`
