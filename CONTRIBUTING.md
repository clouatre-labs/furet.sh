# Contributing

## Prerequisites

- Install `git`, [`gh`](https://cli.github.com/), and GPG commit signing, with an SSH key registered on GitHub.
- Verify authentication: `ssh -T git@github.com && gh auth status`.

## Build & test

```sh
cargo build --release
cargo test
```

CI gates coverage (`cargo llvm-cov` step in `.github/workflows/ci.yml`); summarize locally with `cargo llvm-cov --summary-only` (needs `cargo-llvm-cov` and `llvm-tools-preview`).

## Commits

Follow [Conventional Commits](https://www.conventionalcommits.org/) (types per `@commitlint/config-conventional`), GPG-signed with a [DCO](https://developercertificate.org/) sign-off:

```bash
git commit -S --signoff -m "feat(scope): short description"
```

Include REUSE SPDX headers (`SPDX-License-Identifier` and `SPDX-FileCopyrightText`) on new source files.

## Demo recording (optional)

`docs/demo.tape` records `scripts/demo.sh` on demand (no recording is committed): `cargo build --release && vhs docs/demo.tape`, with vhs [v0.12.1](https://github.com/charmbracelet/vhs/releases/tag/v0.12.1) or newer. Scene 2 calls Layer 1 and needs the Cloudflare credentials; do not export `DEMO_LIVE` into the `vhs` invocation.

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

- The release workflow checks that the tag is signed and its commit is on `main` before it builds anything.
- When the release changes rule behavior, update the furet rows (version and SHA256 for both platforms) in `clouatre-labs/.github`'s `tools.lock`.
- After the release, sync `clouatre-labs/furet-site` (`bun run verify-sync` must pass) and put breaking changes with migration steps at the top of the release notes.

Pushed tags are immutable; never delete or re-tag one. If a release workflow fails on a tag, fix on `main`, bump to the next patch version, merge, and tag the new version.

## Policies

[AI_POLICY.md](AI_POLICY.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) · [SECURITY.md](SECURITY.md) · [docs/REPO-STANDARDS.md](docs/REPO-STANDARDS.md)

## Issue and PR templates

GitHub fills in the template when you open an issue or pull request in the browser. From the command line, run `gh repo view --json issueTemplates,pullRequestTemplates` first, because `--body` and `--body-file` apply no template. Templates are inherited from [clouatre-labs/.github](https://github.com/clouatre-labs/.github), so this repo has no copies.
