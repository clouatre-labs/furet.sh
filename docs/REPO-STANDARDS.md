# Repository Standards

This document maps every repo-level CI and security artifact to its purpose and records the decisions behind it. Org-wide methodology and golden workflows live in `clouatre-labs/.github` (`ORG-STANDARDS.md`, `docs/golden-workflows.md`); this file describes how this repository calls them.

## Runner Policy

- **Private repositories**: every job runs on the org self-hosted `oci-arm` runner. GitHub-hosted labels (`ubuntu-*`, `windows-*`, `macos-*`) are forbidden because hosted minutes are billed. Add new private repos to the `oci-arm-private` runner group.
- **Public repositories**: every job runs on GitHub-hosted `ubuntu-26.04-arm`. Self-hosted runners are forbidden on public repos.
- `ci.yml` and `aptu-*.yml` select the runner dynamically via `github.event.repository.visibility == 'public' && 'ubuntu-26.04-arm' || 'oci-arm'`, so derived repos pass CI on PR #1 regardless of visibility and never bill hosted minutes when private.
- The `oci-arm` image is minimal: jobs install pinned tools via golden composite actions (`actions/setup-gh`, `actions/setup-chrome`) or setup actions, never on the host. `.github/actionlint.yaml` declares `oci-arm` for local `actionlint` runs.
- Private repos that want stalled-runner alerts can add `.github/workflows/runner-watchdog.yml` calling the golden `runner-watchdog.yml` with `label: oci-arm`.

## Artifacts

| Artifact | Purpose | Source |
|---|---|---|
| `.github/workflows/ci.yml` | Required check `CI Result`; calls golden `lint-commits` and `security-lint` (TruffleHog, zizmor, REUSE, markdownlint, runner-policy via `actions/setup-gh`) | golden callers |
| `.github/workflows/aptu-review.yml`, `aptu-triage.yml`, `aptu-scan-security.yml` | `repository_dispatch` callers of `aptu-github-app` (pinned to `main`, which uses `actions/setup-gh`) | app callers |
| `.github/actionlint.yaml` | Declares `oci-arm` to `actionlint` | repo |
| `.github/CODEOWNERS` | `@clouatre-labs/maintainers` on all paths; `@clouatre-labs/security-reviewers` on `.github/workflows/` | org standard |
| `.github/aptu.yml`, `.github/instructions/pr-review.md` | aptu GitHub App config and PR review instructions | repo |
| `REUSE.toml`, `LICENSES/Apache-2.0.txt` | REUSE 3.2 licensing for repo metadata; new source files carry SPDX headers | repo |
| `renovate.json` | Single root Renovate config extending `local>clouatre-labs/.github//default` | org preset |
| `.commitlintrc.yml`, `.markdownlint.jsonc` | Commitlint and markdownlint rules read by golden workflows | repo |

*Table 1: Committed CI and security artifacts.*

## Branch Protection

Org-wide settings (squash-only merges, auto-merge, delete branch on merge, labels, and root community files) are synced by `clouatre-labs/.github` (`apply-org-settings.sh`). Two ruleset layers protect `main`:

1. **Org ruleset `Main Branch Protection`**: enforces pull requests, signed commits, no force-push/deletion, and `DCO`.
2. **Repo ruleset**: requires only the `CI Result` aggregate check (adding language jobs means adding them to `ci-result`'s `needs`, never editing the ruleset):

```bash
REPO=$(gh repo view --json nameWithOwner -q .nameWithOwner)
gh api "repos/$REPO/rulesets" -X POST --input - <<'EOF'
{
  "name": "Protect main branch",
  "target": "branch",
  "enforcement": "active",
  "conditions": { "ref_name": { "include": ["refs/heads/main"], "exclude": [] } },
  "rules": [{
    "type": "required_status_checks",
    "parameters": {
      "strict_required_status_checks_policy": true,
      "required_status_checks": [{ "context": "CI Result" }]
    }
  }]
}
EOF
```

## Decisions

- **Golden workflows over per-repo copies.** Commitlint, TruffleHog, zizmor, REUSE, markdownlint, runner-policy, `setup-gh`, `setup-chrome`, `app-commit`, and the watchdog live once in `clouatre-labs/.github` and are pinned by full commit SHA. Weekly drift is checked by `golden-drift-audit.yml` in `.github`.
- **Non-SARIF `security-lint.yml` inside `ci.yml`.** Calling `security-lint.yml` inside `ci.yml` works on both public and private repos without Code Security setup, runs `runner-policy`, eliminates separate stub workflows, and keeps every ruleset down to one check name (`CI Result`).
- **One root `renovate.json`.** Renovate reads root `renovate.json` before `.github/renovate.json`; keeping only the root copy avoids silent drift.
- **Org-inherited issue and PR templates.** Public `clouatre-labs/.github` provides default issue templates and `PULL_REQUEST_TEMPLATE.md` to every org repo (public and private).
- **No `.github/zizmor.yml`.** Workflows pass `zizmor --min-severity medium` with zero suppressions.

## Post-Clone Checklist

1. Private repo: add it to the `oci-arm-private` runner group (optionally add `runner-watchdog.yml` with `label: oci-arm` per `clouatre-labs/.github`). Public repo: no runner or workflow edits needed.
2. Fill in `README.md`, `AGENTS.md`, and language rules in `.github/instructions/pr-review.md`.
3. Create the repo ruleset above requiring `CI Result`.
4. Add language build, test, and lint jobs to `.github/workflows/ci.yml` and include them in `ci-result`'s `needs`.
5. Verify locally: `actionlint && zizmor --min-severity medium .github/workflows && bunx markdownlint-cli2 '**/*.md' && uvx reuse lint`.
