# Furet — Product Specification

**Status:** Active (current version: `Cargo.toml`)
**Domain:** furet.sh
**License:** Apache-2.0
**Naming (resolved):** repo `clouatre-labs/furet.sh`, crate `furet-cli` (published on crates.io), binary `furet`. crates.io forbids dots in package names, so `furet.sh` cannot be the crate name; `furet` itself is taken by an unrelated Postgres/ClickHouse CLI.
**Predecessors:** `aptu`, `aptu-github-app` (archived on Furet's first stable release)

---

## 1. Summary

Furet is a **local-first code review harness** that finds defects in a diff before a human does, using a two-layer design:

1. **Layer 0 — Deterministic checks.** Regex and pattern-based rules (tree-sitter later) that run offline, with zero API keys, and never miss the defect class they encode.
2. **Layer 1 — Decision model.** A single Clef 2 call (Cloudflare Workers AI) that answers typed questions about the diff with probabilities. No prose generation, no chat JSON, no multi-provider plumbing.

**The one-line pitch:** *Stop asking a chatbot to be a linter.*

## 2. Background: what aptu taught us

Direct lessons carried into this spec (details in aptu's audit docs, cited by the ADRs in Annexe A): 97% of aptu usage was PR review, so Furet is review-only, with no triage and no issue lint. The missed blockers lived in checkable families (workflow permissions, environment mismatch, cron windows, fail-open casts, wei arithmetic), so Layer 0 encodes exactly those families. Guidelines biased the model toward empty findings and the verification pass could only delete, so there are no guidelines and no verify pass — policy is code, evaluated in CI. aptu's verdict was decorative, so here verdicts are wired to exit codes and gates are the product. Multi-provider abstraction, fallback chains, and model-tier routing cost ~5-6k LOC of compensation, so there is one endpoint, one key, one model, no fallback chain; and the GitHub App (7.3k LOC of TypeScript serving 10 repos) is replaced by a binary, installable prebuilt (GitHub Release, `cargo binstall`), with model self-reported confidence replaced by calibrated probabilities from the decision model.

## 3. Principles

1. **Deterministic before statistical.** If a rule can be written as code, it is a rule. The model is only asked questions a rule cannot answer.
2. **The cheapest model call is the one you skip.** Layer 0 runs keyless and offline; Layer 1 is one call, and only when Layer 0 leaves findings to judge.
3. **Probabilities, not prose.** Output is typed findings with numbers. Templates render text; nothing generates prose.
4. **Policy is code.** Thresholds live in a versioned, testable policy file, not in a prompt.
5. **Local-first.** Reads from the working tree and git. Network is optional and Furet degrades cleanly without it.
6. **Low maintenance surface.** One crate, one model client, no plugin registry, no provider abstraction.

## 4. Goals and non-goals

### Goals

- `furet review` on a branch gives a findings report in seconds, zero configuration.
- Layer 0 alone catches the aptu-blocker families: CI workflow permissions/environments, cron window sanity, fail-open parsing, numeric-constant sanity, secrets.
- Layer 1 (Clef 2) supplies risk routing and judgment calls with calibrated probabilities, in a single request.
- CI gating via `--fail-on`, verdicts, and exit codes; SARIF for GitHub Code Scanning.
- A fixture eval suite that scores every change to rules or policy; Layer 0 fixtures run in CI without any key.

### Non-goals

- No issue triage, no issue-body linting.
- No prose review comments, summaries, or "strengths" sections.
- No GitHub App, no webhooks, no server, no hosted anything.
- No multi-provider abstraction, no model-tier routing, no fallback chains.
- No AST context injection, no repo-tree ingestion, no retrieval engine. (Tree-sitter grammars are a parsing-accuracy upgrade, not context injection.)
- No auto-merge, no code modification, ever. Advisory only.
- No MCP server, no dashboard, no daemon.

## 5. Users and use cases

| User | Use case |
|---|---|
| Solo maintainer | `furet review` before opening a PR |
| Team in CI | `furet review --fail-on issue` as a required check; SARIF upload |
| Reviewer of AI-generated PRs | Gate the class of PRs aptu's AI review failed on |
| Security-minded repo owner | `furet scan --output sarif` on push, no model key required |

## 6. Architecture

```text
git diff / working tree
  → Layer 0: findings engine (rules/)
  → [optional] Layer 1: Clef 2 decision call
  → policy table merge
  → Report: text / JSON / SARIF
  → exit code (CI gate)
```

**Crate layout (single crate `furet-cli`, lib + bin `furet`):**

```text
src/
├── main.rs          # CLI (clap derive)
├── review.rs        # `review` subcommand (bin module)
├── lib.rs           # library root (internal, not a stable API)
├── diff/            # git plumbing: unified diff parsing
│   ├── mod.rs       # changed-file listing, repo root, file content
│   ├── parse.rs     # `--raw -z` and `+++ ` path parsing
│   └── unified.rs   # unified diff text -> ChangedFile/hunks
├── findings.rs      # Finding type, severity, confidence
├── rules/           # Layer 0: one module per rule family
│   ├── mod.rs       # registry; rules read [environments] from the loaded Policy
│   ├── hygiene.rs   # size, generated files
│   ├── secrets.rs   # secret and token patterns
│   ├── workflow/    # permissions, env, cron (one module per rule)
│   ├── parsing.rs   # fail-open casts, permissive defaults
│   └── numeric.rs   # constant sanity, percent bounds
├── decision/        # Layer 1: Clef 2 client + deterministic risk_area
│   ├── mod.rs       # credentials, wording version, re-exports
│   ├── classify.rs  # DecisionLayer + deterministic risk_area
│   ├── client.rs    # Clef 2 HTTP call, answer parsing, redaction
│   ├── state.rs     # capped redacted request-state builder
│   └── questions.rs # question envelope per SPEC §8.2
├── policy/          # policy table load + verdict gate
│   ├── mod.rs       # Verdict, Policy, gate
│   ├── parse.rs     # furet.toml loading/parsing
│   └── gate.rs      # gate tests (cfg(test))
├── report.rs        # text/JSON/SARIF renderers
├── scan.rs          # whole-tree scan
├── suppress.rs      # furet-suppress.toml acceptance tracking
├── telemetry/       # JSONL run log in the XDG state dir (best-effort)
│   ├── mod.rs       # RunRow, state_file, append_row_to, append_row
│   └── tests.rs     # telemetry tests (cfg(test))
fixtures/            # eval corpus: files + expected findings
tests/               # CLI and fixture-gate tests
```

Release profile (`Cargo.toml`): `opt-level = "s"`, `lto = "fat"`, `codegen-units = 1`, `strip = "symbols"` — measured at roughly 40% smaller archives at timing parity. The panic strategy stays `unwind` so a panic keeps the Rust exit code 101 and §9's table stays authoritative (mandatory).

## 7. Layer 0 — Deterministic findings engine

### 7.1 Finding type

Implemented in `src/findings.rs` (M0): `rule_id`, `severity` (Info | Suggestion | Warning | Issue), `confidence` (Certain | High | Medium, rule-authored, never model-authored), `file`, `line`, `message`, `remediation`, `authority` (CWE/OWASP/docs URL), `origin` (Rule | Decision). Every finding carries pre-written remediation and an authority URL. No pipeline stage lets a model write finding text.

### 7.2 Launch rule families

| Family | Rule examples | Notes |
|---|---|---|
| **CI workflows** | `wf/missing-permission` (workflow uses `gh pr …` or `gh api` with no `permissions:` block, or a `gh pr` write without a write scope; `gh api` passes under any block, since its required scope cannot be read from the command), `wf/removed-permissions` (diff removes a permissions block or granted scope with no compliant post-image; deleting a job together with its block is compliant when the top-level block stays and every remaining job has its own), `wf/pull-request-target` (untrusted-code checkout in `pull_request_target`), `wf/cron-window` (schedule windows that cannot fire), `wf/env-mismatch` (workflow environment not declared in `[environments]` in `furet.toml`) | Encodes aptu blockers |
| **Fail-open parsing** | `parse/fail-open-cast` (TS `as` / Rust `as` casts permissive-first), `parse/unknown-to-permissive` (match arms mapping unknown input to the live/enabled branch) | Regex-based at PoC; tree-sitter later |
| **Numeric sanity** | `num/constant-order-of-magnitude` (wei/decimals-style conversions), `num/percent-bounds` (rule severity is Suggestion; only the physically impossible bps > 10000 branch overrides per-finding to Issue — percent > 100 and negative rates stay suggestions) | Narrow, high-precision rules only |
| **Secrets** | `sec/hardcoded-secret`: port of aptu `security/patterns.json` plus AWS, Slack, JWT, PEM private-key, and credentialed database-URL patterns | Ported and tested in aptu |
| **Diff hygiene** | `hygiene/generated-file`, `hygiene/oversize-file` (data formats — JSON, lockfiles, patches, SVGs, minified bundles — are out of scope, issue #106; `review` fires only on a text file that the change creates over the threshold or pushes past it, issue #333) | M0, done |

Comment lines are not rule evidence: a pattern that only appears on a full-line YAML `#` comment does not fire; an inline trailing comment after real code does not mask the line. Some bug classes are delegated to specialized tools rather than reimplemented as Layer 0 regexes: workflow script injection, unpinned third-party actions, and invalid cron dates belong to zizmor/actionlint, and JSON-embedded or unquoted YAML secrets belong to Betterleaks; known regex-scope misses are documented in `fixtures/README.md` rather than massaged into passing.

Diff-mode review reports findings only on added lines: a defect on an untouched context line is pre-existing and does not fail the gate. Whole-file rules are exempt and fire whenever the file is part of the diff, with one exception below — `hygiene/*` (anchored at line 1), `wf/missing-permission`, and `wf/pull-request-target` (anchored at the matching line) — and files whose diff carries no line hunks (pure renames, mode-only or binary changes) are also reviewed in full, since there is no added-range evidence to narrow to. The exception is `hygiene/oversize-file`, which `Rule::applies_to_change` limits to files the change makes oversize: the old line count is the new count minus added plus removed lines, and a file already over the threshold, or holding a NUL byte (binary), does not fire. A diff without hunks leaves the count unchanged, so a pure rename or a binary change does not fire, and neither does a new text file that `.gitattributes` marks `-diff`. A renamed file is compared with its source only when git detects the rename; otherwise it counts as new. `scan` has no old state and flags every oversize text file. Removal evidence runs through a separate `Rule::check_diff` hook over the parsed `ChangedFile` list: `wf/removed-permissions` fires (Warning severity) when a hunk removes a permissions block or granted scope — with the comment guard re-applied on removed text — and the post-image no longer carries that evidence, so churn that removes and re-adds the same scope in one diff does not fire. A removed block is also silent when the post-image keeps its top-level block and every job has its own, which allows deleting a job with its block; it still fires when a remaining job inherits the top-level block or another mapping follows `jobs:`. The rule deliberately co-fires with `wf/missing-permission` when privileged usage is retained, each rule reporting its own facet, with `furet-suppress.toml` as the acceptance escape hatch. One scope miss is documented, not worked around: a pure file deletion produces no `ChangedFile`, so removing a violating workflow by deleting it outright is invisible to diff-mode review. Hunk parsing treats `+++ ` as a file header only outside a hunk and ends a hunk at the next `diff ` line, so added content shaped like a header cannot hide later hunks. The diff compares raw content, with external diff and textconv drivers off, since a driver that changes line counts would shift the added ranges, and with inter-hunk context pinned to zero, so `diff.interHunkContext` cannot merge hunks across untouched lines. Changed paths must be valid UTF-8: a non-UTF-8 path exits `2` instead of being reviewed as empty, while file content stays leniently decoded; staged and range reviews read the diff's destination blobs by object id through one `git cat-file --batch` process, so a failed read exits `2` and a submodule entry has no content. A symlink is reviewed as its target text, which is what its blob holds, in every mode; the target itself is never read. Untracked files are out of review scope — `review` only sees paths named by `git diff` — while `scan` covers tracked plus untracked-but-not-ignored files, is gitignore-aware inside a repository (`git ls-files`) and plain-walks outside one, never following symlinks. It reads each path once, even while a merge conflict lists it once per index stage. It scans every valid UTF-8 file, decodes other text leniently as `review` does, and skips a file as binary when it is not valid UTF-8 and holds a NUL byte.

### 7.3 Rule contract

- A rule is a pure function over file content / diff: no I/O, no clocks, no randomness — fixture-testable. The contract covers both sides of the evidence: `Rule::check` reads file content, and the defaulted `Rule::check_diff` and `Rule::applies_to_change` read the parsed diff and the post-image content; the harness and `review` perform all diff parsing, so rules stay pure.
- Rules declare applicability with a path predicate (`Rule::applies`); a workflow rule never runs on `*.rs`.
- Every rule ships with at least one positive fixture, one negative fixture, and one anti-fixture (near-miss that must NOT fire). Diff-mode rules gate through `*.diff` fixtures parsed by the harness.
- Layer 0 always runs. No policy key disables a rule or changes its severity; accepted findings go in `furet-suppress.toml` (§10), and the decision layer is advisory: it never drops, escalates, or otherwise alters any finding, including an `issue` finding (issue #266).

## 8. Layer 1 — Decision model (Clef 2)

### 8.1 Why a decision model

Clef 2 returns typed answers with per-option probabilities natively: one pass, no output tokens billed, zero data retention, 65k-token context. Ambiguous Layer 0 findings are simply *questions* in the same request.

### 8.2 Request sketch

Transport verified against our production Clef client (clouatre-labs/decisions-judge-mcp, `providers/clef.mjs`): Bearer `CLOUDFLARE_API_TOKEN`, account-ID URL route, body selector `"clef-2"`, envelope `result.answers`.

Sister implementation: hwo (`clouatre-labs/hwo`, `src/clef/`) runs the same protocol as a superset (three model selectors, images, retries, spec validation); this client is a deliberate minimal copy (clef-2 only, one call, no retry). A shared crate was evaluated 2026-12-24 and rejected: the duplicated surface is ~250 lines of stable protocol, less than the release pipeline a crate would add. Protocol-level facts and fixes (endpoint, envelope, caps, provider error codes, e.g. the slash-in-choice-ID rejection, cloudflare/ai#702) apply to both repos; mirror them.

Core questions (stamped via `context.wording_version` = `WORDING_VERSION = 2` in `state`; the `questions` object contains only question specs because the API rejects extra keys): `needs_human` (noul; `"Should a human reviewer approve this diff before it merges?"`), plus one generated `choice` question per Layer 0 finding (`finding_0`, `finding_1`, ...): `keep / drop / escalate`. Clef 2 accepts at most 64 questions per request, so with 64 or more findings only `needs_human` is sent and the gate keeps every finding.

`risk_area` (`none`, `money`, `auth`, `ci`, `data`) is classified deterministically by `decision::classify_risk_area` in priority order `money > auth > ci > data > none` from changed file paths and added lines, and is included in `build_state` as `context.risk_area`.

State: metadata-only summaries plus each file's added lines and `@@` hunk headers, all redacted (`[redacted]`) through the Layer 0 secret patterns plus PEM private-key detection before any payload leaves the process, byte-capped at 4 KiB per file / 32 KiB total; truncation is marked with a boolean. Key detection covers every added line from a private-key `BEGIN` marker through its `END` marker, tracked past the byte caps, and, when no added line holds the `BEGIN` marker (a key rotated in place), the lines shaped like a key body: a mixed-case base64 row of 64 to 76 characters, plus the shorter last line after such a row or before a private-key `END` marker. Rows inside a public block whose `BEGIN` marker is in the hunk (a certificate) are sent; without that marker they are redacted, as is any other line of that shape. A hunk header that quotes a body row is redacted the same way; in a file with any line detected as key text, so is a header that quotes a single base64 token, which can be a key's short last line. Files with no retained added lines degrade to metadata-only summaries. Layer 1 is advisory (issue #266): the model's answers are displayed and recorded but never change the findings or the verdict, so the model can never block the run. The verdict comes only from the deterministic `[risk]` rules — a `[risk]` rule match yielding `request_changes` / `needs_human` on a finding at/above its `min_severity` fails the gate with exit `1`; the model's `needs_human` probability is reported and has no gating effect. This supersedes the issue #205 exit-1 promise for Layer 1 only.

### 8.3 Policy table (furet.toml, versioned)

```toml
[policy]
version = 1

[gate]
fail_on = ["issue"]

[risk]
money = { verdict = "request_changes", min_severity = "warning" }
auth  = { verdict = "request_changes", min_severity = "warning" }
```

The policy table is the only behavior-tuning surface: data, not prompt text, diffed in PRs like code, exercised by the eval suite. No prompt overrides, no model tier settings.

Decision eval (SPEC §15): `fixtures/eval/` holds answer envelopes recorded over a synthetic corpus, stamped with `decision::WORDING_VERSION` (mirrored as `context.wording_version` in `state`). They are the baseline for the two replays below; the answers are advisory, so no policy key is tuned from them. The offline replay (`tests/eval_replay.rs`) pins `Policy::default()` (never `policy::load`) and checks the verdict and post-gate findings, which never depend on the model. The weekly Clef-2 live replay (`.github/workflows/eval-drift.yml`) checks the model itself. Both fail on a wording-version mismatch so answers to reworded questions are never silently reused. Envelopes with `expected.error` set are offline-only (they exercise the malformed-call degrade path the live endpoint cannot reproduce) and are skipped before any HTTP call, so they produce no record and never pollute the drift signature. Each drift record carries the live and recorded per-finding choices (`choices` / `choices_expected`, comma-joined `rule_id:choice` strings, where the choice is `keep`, `drop`, `escalate`, or `missing` for an unanswered finding), and drift is any mismatch between the two. The `needs_human` probability is not compared.

### 8.4 Degradation

- No `CLOUDFLARE_API_TOKEN` / `CLOUDFLARE_ACCOUNT_ID` → Layer 0 only. The report prints `decision layer: skipped (no key)`; `--no-model` and a run with no findings print `skipped (--no-model)` and `skipped (no findings)`. Supported mode, not an error.
- Decision call fails or times out (10 s hard limit), or returns a malformed answer (a `needs_human` probability that is not a number in [0, 1], or an unknown per-finding choice) → same as no-key mode with a warning line. No retries, no fallback chain.
- Cloudflare is the only Layer 1 provider at launch; the client is one module (`src/decision/client.rs`), so a second provider is a contained change. Open-weight Clef models (Apache-2.0) are the escape hatch.

## 9. CLI reference

```text
furet review [REFERENCE]     Find defects in the working tree (default), staged diff, or ref range; REFERENCE requires --base
  --base <BASE>              Base ref; alone, diffs BASE...HEAD; with REFERENCE, diffs BASE...REFERENCE
  --staged                   Review only staged changes; conflicts with --base and REFERENCE
  --fail-on <SEV>            Lowest severity that fails the run: info|suggestion|warning|issue (overrides policy.fail_on)
  --output <text|json|sarif> Output format (default: text)
  --no-model                 Force Layer 0 only
  --policy <PATH>            Policy file (default: repo-root furet.toml, else built-in defaults)
  --record                   Merge the run's findings into furet-suppress.toml (accepted findings; gate still applies)
  --no-suppress              Disable furet-suppress.toml filtering for this run

furet scan [PATH]            Layer 0 over a whole tree (no diff, no model). Default: "."; inside a git repository the walk is gitignore-aware (git ls-files)
  --fail-on <SEV>            Same semantics as review
  --exclude <PATTERN>        Repeatable; skips files with a path component equal to PATTERN or a name ending in it
  --output <text|json|sarif> Output format (default: text)

furet policy validate        Validate the policy file and print the effective config as JSON (warnings on stderr)
  --policy <PATH>            Same as review
furet rules list             List rule IDs, severities, confidence, and descriptions
```

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Clean / `approve` with no findings at or above `--fail-on` |
| 1 | Findings at or above `--fail-on`, or `verdict` is `request_changes` / `needs_human` from a config-driven `[risk]` rule (Layer 1 answers are advisory and never gate; supersedes the #205 exit-1 promise for Layer 1 only) |
| 2 | Usage or runtime error — including review outside a git repository, a `--base` value that is empty, blank, or starts with `-`, an empty or blank REFERENCE, REFERENCE without `--base`, `--staged` combined with `--base` or REFERENCE, an unparseable diff header, an invalid `furet.toml`, or a corrupt `furet-suppress.toml` (fail-closed targeting never yields a findings verdict) |
| 101 | Rust panic — panic strategy stays `unwind` (§12); a panic keeps the Rust exit code 101 and is a bug, never a normal verdict |

### Report format (text)

```text
decision layer: on — diff sent to Cloudflare Workers AI
issue  wf/missing-permission  .github/workflows/payout.yml:31
  workflow runs `gh` commands implying write scopes but declares no permissions block granting them; the GITHUB_TOKEN falls back to the default (often too broad) policy
  fix: see the linked authority for the recommended fix

1 finding(s): issue=1
Decision: risk_area=money · needs_human=0.88 → verdict: REQUEST_CHANGES
```

### Agent contract (`furet.report/v1`)

With `--output json` on `review` or `scan`, stdout is a single self-contained JSON document (`"schema": "furet.report/v1"`) with no prefix or suffix prose:

- Always present: `schema`, `findings` (`rule_id`, `severity`, `confidence`, `file`, `line`, `message`, `remediation`, `authority`, `origin`), and `summary` (`total`, `by_severity`).
- Review gate metadata (present on `review`, omitted on `scan`): `layer` (`"deterministic"` or `"decision"`), `verdict` (`"approve"`, `"request_changes"`, or `"needs_human"` — derived only from deterministic `[risk]` rules, never from the advisory model answers), `risk_area`, and `needs_human` (omitted when Layer 1 did not run; reported only, never gating).
- Layer 1 outcome (present on `review` JSON): `layer1.status` (`"ran"`, `"failed"`, or `"skipped"`) plus `layer1.rejected_drops` (drops rejected by the Severity::Issue floor, counted by simulation since Layer 1 is advisory and findings are never mutated). SARIF carries the same outcome as run properties (`layer1Status`, `rejectedDrops`); gate outcome is JSON/text-only, never SARIF results.
- Acceptance tracking (present on `review` only when > 0 findings were suppressed): `suppressed` (integer count of findings filtered out by `furet-suppress.toml`), also emitted as the SARIF run property `suppressed`; suppressed findings never appear in `findings` or SARIF `results` and never fail the gate.
- SARIF (`--output sarif`) emits SARIF 2.1.0 with the same findings.

## 10. Configuration

Zero configuration for the default experience. Optional files:

- **`furet.toml`** (policy table and `[environments]` protected-environment inventory): first found wins, no merge (`--policy <PATH>` > repo-root `furet.toml` > built-in defaults). A missing `--policy` path, a `[policy] version` other than 1, or invalid TOML exits 2; unknown keys and invalid `[gate]`/`[risk]` values warn on stderr and keep the defaults. `scan` reads the repo-root `furet.toml` (outside a repository, the scan path's).
- **`[environments]` in `furet.toml`** (protected environment inventory for `wf/env-mismatch`):

  ```toml
  [environments]
  protected = ["production", "staging"]
  ```

  It is read from the same file as the policy table (`--policy` or repo-root `furet.toml`). Missing or empty `[environments]` is a no-op; a wrong type or unknown key is a policy error (exit 2). This table replaces the former standalone `.furet/environments.toml` (breaking change in 0.4.2).
- **`furet-suppress.toml`** (accepted findings for `review` and `scan`): list of fingerprints with optional reasons:

  ```toml
  [[findings]]
  fingerprint = "0123456789abcdef"
  reason = "accepted by owner"
  ```

  A fingerprint is a 16-hex-char FNV-1a hash over rule id, file path, line number, and a normalized message (whitespace collapsed), stable across runs and platforms. A finding that moves lines no longer matches its acceptance (fail closed: it resurfaces); stale entries (matching no current finding) are reported by `furet scan` over the repository root without `--exclude`, never by `review` — re-record or remove them. A missing file is a transparent no-op; a corrupt file fails both `review` and `scan` with exit 2; an unknown top-level key warns on stderr and is ignored. Both `review` and `scan` honor acceptances: accepted findings are filtered out, never fail the gate, and are counted in the stderr footer (`scan`'s JSON/SARIF output shows the filtered findings). `review --record` merges the run's findings into the file, sorted by fingerprint and deduplicated, preserving existing reasons; re-record after upgrades or line shifts. As of the oversize-file fingerprint fix (issue #265), stored `hygiene/oversize-file` acceptances recorded before this change no longer match (their fingerprints embedded the volatile line count): re-record them once after upgrading. Suppressed findings never fail the gate, never reach the Layer 1 call, and are counted in the stderr footer, the top-level JSON `suppressed` field, and the SARIF run property `suppressed` — never silently dropped. `sec/hardcoded-secret` findings are never suppressible: the redacted message keeps only the first 4 characters and the length, so a fingerprint cannot tell two same-shape keys apart; remove and rotate the secret instead. The rule instead exempts test, fixture, and eval-data paths by design (issue #252, prompted by the furet-eval corpus, following the component-exact tests/fixtures precedent of issue #106): any path containing a path component exactly equal to `tests`, `fixtures`, or `lots` — at any depth — is skipped. The match is component-exact only: no globs, no substring or filename match, so `src/lots.json` and `src/lots.old/main.rs` still trigger. Broader configuration (e.g. an allowlist of extra exempt components) is deliberately deferred until a second real consumer appears (rule of three); no timeline is promised.

Environment: `CLOUDFLARE_API_TOKEN` + `CLOUDFLARE_ACCOUNT_ID` (Layer 1 only). No `[ai]` section, no provider, no model, no prompt paths, no timeouts.

### 10.1 Telemetry run log

Every `review` run appends one JSONL row to `${XDG_STATE_HOME:-$HOME/.local/state}/furet/<hostname>.jsonl` (best-effort: a logging failure never changes the exit code, findings, stdout, or stderr). The row's serialized key order is fixed by the field declaration order:

- `timestamp`: ISO-8601 UTC wall-clock time of run start.
- `ts`: Unix seconds of run start.
- `repo`, `base`: `owner/name` from the origin remote (null when absent) and the reviewed base ref (null when unset).
- `exit_code`: the run's gate exit code (2 for environment errors).
- `decision_layer`: `on` | `skipped` | `failed`; `decision_layer_reason` explains skips.
- `findings`: per-severity counts (`info`, `suggestion`, `warning`, `issue`).
- `fail_on`: the applied gate severity.
- `version`: the furet version that wrote the row.
- `duration_ms`: milliseconds from process start (`mark_start()` in `main`) to the row's append; `0` when the start instant was never stamped. Because the stamp precedes argument parsing, exit-2 environment-error rows carry a duration too.
- `verdict`: the gate verdict, spelled as in `furet.report/v1` JSON (`approve` | `request_changes` | `needs_human`); `none` when the run errored before the gate. This is the field that makes a `needs_human` verdict visible to passive telemetry even when the exit code misbehaves (issue #216).
- `exit_class`: `gate` (the run reached the gate) | `usage` (the invocation's own arguments were rejected, e.g. an empty or option-like `--base`) | `environment` (pre-gate failure: repo root resolution, git, policy or suppress loading). Clap argument-parse errors exit before any row exists, so they never appear in the log.
- `findings_detail`: one entry per Layer 0 finding (issue #257), trailing all other keys and omitted when empty so old and new rows interleave in the same file. Each entry carries `rule` (rule id) and `severity`, plus `layer1` (`keep` | `drop` | `escalate`) only when the decision layer ran and produced one decision per finding; `layer1` is omitted on every entry when the layer was skipped or failed. Entries carry no file paths, code snippets, or diff content.

## 11. Integration

- **Pre-commit:** `furet review --staged --fail-on issue`
- **Pre-push:** the org `ci-local.sh` hook (clouatre-labs/dotfiles githooks/pre-push) runs `furet scan --fail-on issue .` when the caller stub sets `furet: true`, the same command as the golden CI job; the scan honors `furet-suppress.toml` acceptances and fails closed (exit 2) on a corrupt suppress file.
- **CI:** `furet review --fail-on warning`, or `furet scan --output sarif .` for Code Scanning. No `GITHUB_TOKEN` needed. On untrusted PR heads pass `--no-suppress` and an explicit `--fail-on`: `furet-suppress.toml` and `furet.toml` are read from the PR head, so a PR could suppress its own findings (both `review` and `scan` honor acceptances) or loosen the policy; protect both files with CODEOWNERS.
- **GitHub Action:** none (ADR-6; the composite `action.yml` was removed in #166). Install the binary with a plain CI step (README "Run in CI"): a checksum-pinned `curl` download from the GitHub Release, Homebrew (`clouatre-labs/tap/furet`), or `cargo install furet-cli` (compiles from source). `cargo binstall` works since 0.4.4 via the pinned `[package.metadata.binstall]` `pkg-url`, but does not verify our `.sha256` sidecars, so it is fine for interactive convenience only; `taiki-e/install-action` falls back to binstall without its own checksum check and is not recommended for CI gates.

## 12. Security, privacy, supply chain

- Layer 0 is local-only by construction: no network code in `rules/`, `diff/`, or `report.rs`; enforced by the offline test suite.
- Layer 1 sends the diff to Cloudflare Workers AI under zero data retention. The report header states which layer saw what.
- Secret redaction on diff assembly, byte caps before any send. Redaction is best-effort (Layer 0 patterns plus PEM private-key lines, §8.2), not a privacy boundary: secrets the patterns miss (JSON-embedded, unquoted YAML, `.env` values) pass verbatim, and so do key body lines without a `BEGIN` marker when they are wrapped at another width, quoted, prefixed, or suffixed (a string literal, a comment, a trailing comma or backslash), or a short last line on its own (including one quoted in a hunk header of a file with no detected key line); use `--no-model` for sensitive repos.
- Supply chain: Apache-2.0, REUSE/SPDX headers, signed commits/tags, `cargo deny check advisories licenses` in CI (deny.toml), self-scan (`furet scan --fail-on issue --exclude fixtures .`) in CI, honoring `furet-suppress.toml` acceptances.

## 13. Evaluation and quality gates

1. **Fixture corpus** (`fixtures/`): minimal files/diffs with expected findings, seeded with the aptu missed blockers + 10+ negative fixtures (near-misses included).
2. **Layer 0 gate (CI, keyless):** every fixture assertion must pass on every PR touching `src/`, `tests/`, or `fixtures/`. This replaces the deleted verification pass.
3. **Decision layer eval (keyed, weekly):** the Clef-2 live replay over `fixtures/eval/` (§8.3) tracks drift in the per-finding `keep`/`drop`/`escalate` choices and files a deduped tracking issue per drift signature (the drifted cases and their choices).
4. **Latency budget:** Layer 0 under 500 ms on a 1k-line diff; end-to-end under 10 s with the decision call.

## 14. Milestones

| Milestone | Deliverable | Exit criteria | Status |
|---|---|---|---|
| **Shipped** | Crate skeleton, diff plumbing and SARIF reports (M0); the `workflow`, `parsing`, `numeric`, and `secrets` Layer 0 families with the fixture corpus (M1); the decision layer with `decision.rs`, `furet.toml` policy, and verdict/gate wiring (M2); keep/drop/escalate per finding, CI self-scan, unified `--output`, deterministic `risk_area`, and the `furet.report/v1` agent contract (M3); plus release engineering — crates.io publishing (trusted publishing, tag-driven `release.yml`), the Homebrew tap with prebuilt binaries, and aptu repo archival | `furet-cli` live on crates.io and Homebrew; Layer 0 fixture gate green; keyed eval and degradation verified | **Done** |
| **Deferred — remaining release engineering** | Docs page | none | SLSA provenance for prebuilt binaries shipped in #120: `release.yml` builds linux x64/arm64 and macOS arm64 binaries, uploads `tar.gz` assets with per-asset `.sha256` sidecars to the GitHub Release, and attests SLSA build provenance via `actions/attest-build-provenance`; `cargo binstall` resolves the assets via `[package.metadata.binstall]` `pkg-url` | Explicitly deferred (docs page only) |
| **Deferred — fuzz deletion** | The cargo-fuzz harness (`fuzz/fuzz_targets/parse_diff.rs` over diff parsing) ships and is kept: deleting it in the same PR that rewrote the parser would remove coverage at the moment of highest risk (#103 deferred the deletion per review). Target covers `furet_cli::diff::parse_unified_diff` and `decision::classify_risk_area` | findings triaged as bugs, not gates | Explicitly deferred |
| **Deferred — per-rule timing** | Opt-in `--timing` table to **stderr** (top-N rules by time, like ESLint `TIMING` / Rslint `--timing`); stdout and JSON schema untouched | Only if a real slowness report or rule-regression need appears; runs are ~tens of ms today | Explicitly deferred |

## 15. Risks and mitigations

| Risk | Mitigation |
|---|---|
| Clef 2 quality may shift | Layer 0 carries the product; the model's answers are advisory and never gate; decision eval tracks drift in the per-finding choices against the answers recorded in `fixtures/eval/` (stamped with `decision::WORDING_VERSION`, which both replays check) |
| Rules produce noise | Anti-fixture per rule; the gate threshold (`--fail-on`, `[gate] fail_on`, default `issue`) changes without a release; `furet-suppress.toml` records accepted findings |
| Numeric rules drift into flaky heuristics | Only narrow, high-precision rules; plausible false positives are `suggestion`, never a gate |
| furet name collisions | Resolved: crate `furet-cli` (published), Homebrew formula name free, binary `furet` |

## Annexe A — Architecture Decision Records

Short-form ADRs (Nygard), each depending only on earlier ones. "Audit root cause N" refers to aptu's review-miss audit (see §2).

### ADR-1 — Two layers: deterministic Layer 0 + exactly one Clef 2 call (accepted)

**Context.** aptu's one-pass model both detected and judged, and missed 6 blockers (audit root cause 1).
**Decision.** A deterministic Layer 0 over diffs and trees; at most one Clef 2 call answering typed questions about Layer 0 findings.
**Consequences.** Detection is reproducible and offline; the model answers only what rules cannot.

### ADR-2 — Keyless Layer 0 gate, fail-safe degradation (accepted)

**Context.** CI gates must run without secrets; aptu degraded silently.
**Decision.** Layer 0 always runs keyless. A missing key, failed call, or timeout degrades to Layer 0 only — a supported mode, never a retry or fallback.
**Consequences.** One endpoint, one model, no fallback chain. Caching deferred; re-reviews are cheap.

### ADR-3 — Policy-is-code (accepted)

**Context.** aptu tuned gate behavior in prompt prose, biasing toward empty findings (audit root cause 3).
**Decision.** All tuning lives in a versioned `furet.toml`, diffed in PRs like code. No prompt overrides.
**Consequences.** Gate behavior is exercised by the recorded calibration corpus in `fixtures/eval/` (offline via the replay tests; the weekly Clef-2 replay checks the model's choices) and reversible without a release.

### ADR-4 — Regex rules, fixture-gated; tree-sitter deferred (accepted)

**Context.** The PoC needs provable precision, not parsing depth.
**Decision.** Rules are regex-based, each gated by positive, negative, and near-miss fixtures. Tree-sitter waits until regex precision is measured. No SARIF input merge (`scan` is first-party only).
**Consequences.** A rule change that breaks a fixture fails CI keylessly.

### ADR-5 — Deterministic verdicts wired to exit codes (accepted)

**Context.** aptu's verdict was decorative: `request_changes` still posted a review reading "Approved" (audit root cause 4). Furet v0.2 asked questions no consumer read.
**Decision.** `risk_area` and `needs_human` are classified deterministically; each finding gets keep/drop/escalate; verdicts map to exit codes. Wording versioned (`WORDING_VERSION = 2`, supersedes v1); `--post` and unused questions cut (PRs #70–#71). Amended (#266): Layer 1 is advisory — the model's `needs_human` answer and per-finding keep/drop/escalate choices are displayed and recorded but never change findings or the verdict, and only deterministic `[risk]` rules gate; this supersedes the issue #205 exit-1 promise for Layer 1 only.
**Consequences.** The gate, not posted prose, is the product; `furet.report/v1` is machine-consumable.

### ADR-6 — Rejected alternatives (accepted)

**Context.** Several aptu-era surfaces were candidates; each fails KISS or the audit evidence.
**Decision.** Rejected: server / GitHub App; multi-provider fallback and model-tier routing (root cause 1 — an unmeasured swap is not a fix); the verify pass (root cause 5 — delete-only pressure); incremental marker review (root cause 6 — hides previously-seen blockers); PR posting; the v0.2 question surface beyond `needs_human` + per-finding choices. Amended (#144): a GitHub Action wrapper was first rejected as one more surface to version and secure; it shipped as a single root composite `action.yml`. Amended again (#166): rejected and removed, because it had no consumers (org CI installs furet from the checksum-pinned `tools.lock`), added a surface to version and secure, and a plain CI step (checksum-verified download, then `furet review --no-suppress`) does the same job. Existing `@v0.4.x` pins keep working because release tags are immutable.
**Consequences.** No plugin registry, no provider abstraction, nothing hosted: a binary, shipped prebuilt (Release assets with SHA256SUMS and SLSA provenance) and installable via plain CI steps.

### ADR-7 — Library surface internal, semver-checks dropped (accepted)

**Context.** #80 added a `semver-checks` CI gate because the `furet-cli` crate is published with a lib target. #123 found zero external library consumers: agents and scripts consume the CLI binary and `furet.report/v1` JSON, not the Rust API (see PRs #93/#94 on report-struct stability pressure).
**Decision.** Reverse the #80 gate: drop the `semver-checks` job from CI. The lib modules are annotated `#[doc(hidden)]` to mark them internal (kept `pub` for tests and the bin). The public contracts are the CLI surface and `furet.report/v1` JSON, documented in the README Agent Contract section and SPEC §9.
**Consequences.** Less CI to guard and freedom to change internal APIs without semver ceremony; in exchange, no stability promise is made to library consumers, and any future external lib consumer would need a new ADR reintroducing an API contract.
