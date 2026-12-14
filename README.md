# furet.sh

furet is a local-first deterministic code review CLI. Layer 0 runs keyless, deterministic rules over git diffs and file trees (exit-code and SARIF friendly); Layer 1 adds a single optional decision-model call later and is deliberately absent from the M0 skeleton.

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
