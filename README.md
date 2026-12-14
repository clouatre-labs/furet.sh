# furet.sh

furet is a local-first deterministic code review CLI. Layer 0 runs keyless, deterministic rules over git diffs and file trees (exit-code and SARIF friendly); Layer 1 adds one optional decision-model call on top of those findings.

## Layer 1 — decision model (optional)

`furet review` makes a single Clef 2 call to Cloudflare Workers AI when both `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` are set, asking typed questions (risk area, needs-human, impact severity, blocker confirmation, plus one keep/drop/escalate question per Layer 0 finding) about the diff and Layer 0 findings. Missing keys, `--no-model`, or a failed/timed-out call (10 s, no retries) degrade to Layer 0 only — the report header states which layer saw what (`decision layer: skipped (no key)` vs `decision layer: on — diff sent to Cloudflare Workers AI`). Verdicts and thresholds come from the policy table (`furet.toml`, see SPEC §8.3): a keep-probability below `[gate] drop_threshold` drops the finding, at/above `escalate_threshold` escalates it one severity step (capped at issue), in between keeps it unchanged. If the decision layer is skipped or fails, every finding is kept.

## Posting to a PR

`furet review --post --pr <NUMBER>` posts the report as a PR comment via `gh pr comment` (requires the `gh` CLI authenticated on the repo). Posting is explicit opt-in — nothing posts on its own — and a posting failure is a warning, never an exit-code change. The comment is a markdown findings table plus the text report.

## CI self-scan

This repository's CI runs a `Furet Scan` job: it builds the release binary, runs `furet scan --fail-on issue` over the repo itself (fixtures excluded), and uploads the SARIF as a workflow artifact.

## Install

Placeholder — publish to crates.io as `furet-cli` in a later milestone.

## What this template provides

Code repository template for software and tooling projects under `clouatre-labs`: golden CI and security workflows, REUSE compliance, Renovate, aptu automation, and AI agent scaffolding. Works out of the box for both public (`ubuntu-26.04-arm`) and private (`oci-arm`) repositories.

## Quickstart

1. Click **Use this template** > **Create a new repository**, then clone locally.
2. **Private repos only**: add the repository to the `oci-arm-private` runner group (CI automatically selects `oci-arm` and never bills hosted minutes).
3. Create the repo ruleset requiring `CI Result` (command in [docs/REPO-STANDARDS.md](docs/REPO-STANDARDS.md#branch-protection)).
4. Replace `{{REPO_NAME}}` in this README, fill in `AGENTS.md`, and add language jobs to `.github/workflows/ci.yml` under `ci-result`'s `needs`.
5. Start contributing (see [CONTRIBUTING.md](CONTRIBUTING.md)): Conventional Commits, GPG signature, DCO sign-off, and REUSE SPDX headers on new source files.

## Repository Standards

Issue templates, PR template, labels, and squash-only merge settings are inherited from `clouatre-labs/.github`. See [docs/REPO-STANDARDS.md](docs/REPO-STANDARDS.md) for the artifact map, runner policy, and golden workflow pins.
