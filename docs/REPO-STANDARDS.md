# Repository Standards

The org-wide baseline lives in [`clouatre-labs/.github`](https://github.com/clouatre-labs/.github/blob/main/docs/REPO-STANDARDS.md) and covers the runner policy, branch protection, golden workflows, and shared decisions. This file records only what is specific to this repository.

## Repo-specific artifacts

| Artifact | Purpose |
|---|---|
| `.github/workflows/ci.yml` | Golden `lint-commits` and `security-lint`, plus Rust and self-scan jobs |
| `.github/workflows/release.yml` | Tag-driven release |
| `.github/workflows/build-and-attest.yml` | Reusable build and provenance, called by `release.yml` (SLSA Build Level 3) |
| `.github/workflows/fuzz.yml` | Weekly fuzz of diff parsing |
| `.github/workflows/eval-drift.yml` | Weekly live replay of `fixtures/eval/` |
| `.github/zizmor.yml` | `ref-version-mismatch` and `stale-action-refs` ignored for `ci.yml` only |
| `deny.toml`, `.gitleaks.toml`, `REUSE.toml`, `.commitlintrc.yml`, `.markdownlint.jsonc` | Config read by golden jobs |
| `.github/renovate.json`, `.github/actionlint.yaml` | Org Renovate preset; `oci-arm` label |
