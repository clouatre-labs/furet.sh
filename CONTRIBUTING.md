# Contributing

## Prerequisites

- Install `git`, [`gh`](https://cli.github.com/), and GPG commit signing, with an SSH key registered on GitHub.
- Verify authentication: `ssh -T git@github.com && gh auth status`.

## Build & test

```sh
cargo build --release
cargo test
```

Statement coverage needs `cargo-llvm-cov` and the `llvm-tools-preview` component: `cargo llvm-cov --summary-only`. CI gates line coverage at 90% and region coverage at 80% via `cargo llvm-cov --locked --fail-under-lines 90 --fail-under-regions 80`.

## Commits

Follow [Conventional Commits](https://www.conventionalcommits.org/) (`feat`, `fix`, `docs`, `refactor`, `ci`, `chore`, `test`), GPG-signed with a [DCO](https://developercertificate.org/) sign-off:

```bash
git commit -S --signoff -m "feat(scope): short description"
```

Include REUSE SPDX headers (`SPDX-License-Identifier` and `SPDX-FileCopyrightText`) on new source files.

## Demo GIF

The README demo is generated from `docs/demo.tape` with [vhs](https://github.com/charmbracelet/vhs), which drives `scripts/demo.sh`; run `cargo build --release` first, then `vhs docs/demo.tape` from the repository root, and commit the regenerated `docs/demo.gif`. Note: vhs v0.12.0 is affected by [charmbracelet/vhs#787](https://github.com/charmbracelet/vhs/issues/787) (exits without writing output), so use vhs 2.x or a build from the fix PR. Rendering is offline by default: `scripts/demo.sh` runs furet with `env -u CLOUDFLARE_API_TOKEN -u CLOUDFLARE_ACCOUNT_ID`, so Layer 1 never runs even on a machine that has credentials. The tape's second scene shows the decision layer; re-render it live with `DEMO_LIVE=1 vhs docs/demo.tape` (requires the Cloudflare credentials) — without the flag that scene reports `skipped (no key)`.

## Branches & Pull Requests

- Branch from `origin/main` with one logical change per PR:

```bash
git fetch -p
git checkout -b feat/short-description origin/main
```

- Open a PR against `main`, complete the PR template, and address feedback with follow-up commits.
- Required checks on `main`: `DCO` (org) and `CI Result` (aggregates `lint-commits`, golden `security-lint` including REUSE, and project jobs).
- PRs squash-merge only; source branches are deleted automatically after merge.

## Releases

1. Bump `version` in `Cargo.toml` (and refresh `Cargo.lock`) via a normal PR and wait until it is merged on `main`.
2. Sync local `main` to `origin/main` (`git fetch -p && git checkout main && git reset --hard origin/main`).
3. Verify `Cargo.toml` matches the target version (`grep '^version = "X.Y.Z"' Cargo.toml`) before pushing a signed tag:

```bash
git tag -s vX.Y.Z -m "vX.Y.Z"
git push origin vX.Y.Z
```

- The version bump PR must also update the `docs/SPEC.md` header (Version/Status/crates.io line); the `doc-versions` CI job enforces this. When the release changes rule behavior, update the furet rows (version and SHA256 for both platforms) in `clouatre-labs/.github`'s `tools.lock`.
- After the release, sync `clouatre-labs/furet-site` (`bun run verify-sync` must pass) and put breaking changes with migration steps at the top of the release notes.

Pushed tags are immutable; never delete or re-tag one. If a release workflow fails on a tag, fix on `main`, bump to the next patch version, merge, and tag the new version.

## Policies

[AI_POLICY.md](AI_POLICY.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) · [SECURITY.md](SECURITY.md) · [docs/REPO-STANDARDS.md](docs/REPO-STANDARDS.md)

## Issue and PR templates

GitHub fills in the template when you open an issue or pull request in the browser. From the command line, run `gh repo view --json issueTemplates,pullRequestTemplates` first, because `--body` and `--body-file` apply no template. Templates are inherited from [clouatre-labs/.github](https://github.com/clouatre-labs/.github), so this repo has no copies.
