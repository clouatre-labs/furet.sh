# Furet — Product Specification

**Status:** Active (current version: `Cargo.toml`)
**Domain:** furet.sh
**License:** Apache-2.0
**Naming (resolved):** repo `clouatre-labs/furet.sh`, crate `furet-cli` (published on crates.io), binary `furet`. crates.io forbids dots in package names, so `furet.sh` cannot be the crate name; `furet` itself is taken by an unrelated Postgres/ClickHouse CLI.
**Predecessors:** `aptu`, `aptu-github-app` (archived on Furet's first stable release)

## 1. Summary

Furet is a **local-first code review harness** that finds defects in a diff before a human does, using a two-layer design:

1. **Layer 0 — Deterministic checks.** Regex and pattern-based rules (tree-sitter later) that run offline, with zero API keys.
2. **Layer 1 — Decision model.** A single Clef 2 call (Cloudflare Workers AI) that answers typed questions about the diff with probabilities. No prose generation, no chat JSON, no multi-provider plumbing.

**The one-line pitch:** *Stop asking a chatbot to be a linter.*

## 2. Background: what aptu taught us

Direct lessons carried into this spec (details in aptu's audit docs, cited by the ADRs in Annexe A): 97% of aptu usage was PR review, so Furet is review-only, with no triage and no issue lint. The missed blockers lived in checkable families (workflow permissions, environment mismatch, cron windows, fail-open casts, wei arithmetic), so Layer 0 encodes exactly those families. Guidelines biased the model toward empty findings and the verification pass could only delete, so there are no guidelines and no verify pass — policy is code, evaluated in CI. aptu's verdict was decorative, so here verdicts are wired to exit codes and gates are the product. Multi-provider abstraction, fallback chains, and model-tier routing cost ~5-6k LOC of compensation, so there is one endpoint, one key, one model, no fallback chain; and the GitHub App (7.3k LOC of TypeScript serving 10 repos) is replaced by a binary, installable prebuilt (GitHub Release, `cargo binstall`), with model self-reported confidence replaced by probabilities from the decision model.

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
- Layer 1 (Clef 2) adds advisory judgment calls with probabilities, in a single request; `[risk]` rules route verdicts deterministically.
- CI gating via `--fail-on`, verdicts, and exit codes; SARIF for GitHub Code Scanning.
- A fixture eval suite that scores every change to rules or policy; Layer 0 fixtures run in CI without any key.

### Non-goals

- No issue triage, no issue-body linting.
- No prose review comments, summaries, or "strengths" sections.
- No GitHub App, webhooks, server, MCP server, dashboard, daemon, or hosted anything.
- No multi-provider abstraction, no model-tier routing, no fallback chains.
- No AST context injection, no repo-tree ingestion, no retrieval engine. (Tree-sitter grammars are a parsing-accuracy upgrade, not context injection.)
- No auto-merge and no code modification, ever.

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
  → policy gate
  → Report: text / JSON / SARIF
  → exit code (CI gate)
```

**Crate layout (single crate `furet-cli`, lib + bin `furet`):**

```text
src/
├── main.rs          # CLI (clap derive)
├── review.rs        # `review` subcommand (bin module)
├── lib.rs           # library root (internal, not a stable API)
├── diff/            # git plumbing and unified diff parsing
├── findings.rs      # Finding type, severity, confidence
├── rules/           # Layer 0: rule registry and families
├── decision/        # Layer 1: Clef 2 client, request state, risk_area
├── policy/          # policy load and verdict gate
├── report.rs        # text/JSON/SARIF renderers
├── scan.rs          # whole-tree scan
├── suppress.rs      # furet-suppress.toml acceptance tracking
└── telemetry/       # JSONL run log (best-effort)
fixtures/            # eval corpus: files + expected findings
tests/               # CLI and fixture-gate tests
```

The release profile and its rationale live in `Cargo.toml`; the panic strategy stays `unwind` so a panic keeps exit code 101 (§9).

## 7. Layer 0 — Deterministic findings engine

### 7.1 Finding type

Implemented in `src/findings.rs`: `rule_id`, `severity` (Info | Suggestion | Warning | Issue), `confidence` (Certain | High | Medium, rule-authored, never model-authored), `file`, `line`, `message`, `remediation`, `authority` (CWE/OWASP/docs URL), `origin` (always `rule`; model output never becomes a finding). Every finding carries pre-written remediation and an authority URL. No pipeline stage lets a model write finding text.

### 7.2 Launch rule families

| Family | Rule examples | Notes |
|---|---|---|
| **CI workflows** | `wf/missing-permission` (workflow uses `gh pr …` or `gh api` with no `permissions:` block, or a `gh pr` write without a write scope; `gh api` passes under any block, since its required scope cannot be read from the command), `wf/removed-permissions` (diff removes a permissions block without adding a replacement; see Removal evidence below), `wf/pull-request-target` (untrusted-code checkout in `pull_request_target`), `wf/cron-window` (a field count other than 5, or day-of-month and day-of-week both restricted, which cron treats as OR), `wf/env-mismatch` (workflow environment not declared in `[environments]` in `furet.toml`) | Encodes aptu blockers |
| **Fail-open parsing** | `parse/fail-open-cast` (a silent or permissive default after a parse call, such as `unwrap_or_default`, `\|\| MAX`, a cast with `unwrap_or`, or a catch/except returning a large default; a cast combined with `??` fires with or without a parse call), `parse/unknown-to-permissive` (a wildcard, default, or else arm near a parse or validate call mapping unknown input to `true`/`Live`/`Enabled`/`Active`/`On`) | Regex-based at PoC; tree-sitter later |
| **Numeric sanity** | `num/constant-order-of-magnitude` (wei/decimals-style conversions), `num/percent-bounds` (rule severity is Suggestion; only the physically impossible bps > 10000 branch overrides per-finding to Issue — percent > 100 and negative rates stay suggestions) | Narrow, high-precision rules only |
| **Secrets** | `sec/hardcoded-secret`: port of aptu `security/patterns.json` plus AWS, Slack, JWT, PEM private-key, and credentialed database-URL patterns | Ported and tested in aptu |
| **Diff hygiene** | `hygiene/generated-file`, `hygiene/oversize-file` (data formats such as JSON, lockfiles, patches, SVGs, and minified bundles are out of scope) | `review` scoping below |

**Comment lines** are not evidence for `wf/*` rules: a pattern that only appears on a full-line YAML `#` comment does not fire; an inline trailing comment after real code does not mask the line.

**Delegated classes** go to specialized tools rather than Layer 0 regexes: workflow script injection, unpinned third-party actions, and invalid cron dates belong to zizmor/actionlint, and JSON-embedded or unquoted YAML secrets belong to Betterleaks. Known regex-scope misses are documented in `fixtures/README.md` rather than massaged into passing.

**Diff-mode scoping:**

- `review` reports findings only on added lines: a defect on an untouched context line is pre-existing and does not fail the gate.
- Whole-file rules fire whenever the file is part of the diff: `hygiene/*` (anchored at line 1), `wf/missing-permission` and `wf/pull-request-target` (anchored at the matching line).
- Files whose diff carries no line hunks (pure renames, mode-only or binary changes) are reviewed in full, since there is no added-range evidence to narrow to. Their line count is unchanged, so `hygiene/oversize-file` does not fire on them.
- `hygiene/oversize-file` is narrower (`Rule::applies_to_change`): it fires only on a file the change makes oversize, taking the old line count as new minus added plus removed, so a file already over the threshold does not fire. Neither does a file holding a NUL byte (binary) or a new text file that `.gitattributes` marks `-diff`.
- A renamed file is compared with its source only when git detects the rename; otherwise it counts as new. `scan` has no old state and flags every oversize text file.

**Removal evidence** runs through a separate `Rule::check_diff` hook over the parsed `ChangedFile` list:

- `wf/removed-permissions` fires (Warning severity) when a hunk removes a permissions block (with the comment guard re-applied on removed text) and the file's diff adds no replacement block, so removing and re-adding the block in one diff does not fire.
- A removed block is also silent when the post-image keeps its top-level block and every job has its own, which allows deleting a job with its block; it still fires when a remaining job inherits the top-level block or another mapping follows `jobs:`.
- It deliberately co-fires with `wf/missing-permission` when privileged usage is retained, each rule reporting its own facet, with `furet-suppress.toml` as the acceptance escape hatch.
- Documented scope miss: a pure file deletion produces no `ChangedFile`, so deleting a violating workflow outright is invisible to diff-mode review.

**Diff plumbing:**

- Hunk parsing treats `+++ ` as a file header only outside a hunk and ends a hunk at the next `diff ` line, so added content shaped like a header cannot hide later hunks.
- The diff compares raw content, with external diff and textconv drivers off (a driver that changes line counts would shift the added ranges) and inter-hunk context pinned to zero (so `diff.interHunkContext` cannot merge hunks across untouched lines).
- Changed paths must be valid UTF-8: a non-UTF-8 path exits `2` instead of being reviewed as empty, while file content stays leniently decoded.
- Staged and range reviews read the diff's destination blobs by object id through one `git cat-file --batch` process, so a failed read exits `2`; a submodule entry has no content.
- A symlink is reviewed as its target text, which is what its blob holds, in every mode; the target itself is never read.

**File walk:**

- `review` only sees paths named by `git diff`, so untracked files are out of its scope.
- `scan` covers tracked plus untracked-but-not-ignored files: gitignore-aware inside a repository (`git ls-files`), a plain walk outside one, never following symlinks. Rules, fingerprints, and reports use paths relative to the repository root, so a subdirectory scan agrees with a root scan; outside a repository, paths are relative to the scan path. A submodule or nested repository is its own root, and a scan of its parent does not enter it. `--exclude` matches below the scan path only.
- It reads each path once, even while a merge conflict lists it once per index stage. It scans every valid UTF-8 file, decodes other text leniently as `review` does, and skips a file as binary when it is not valid UTF-8 and holds a NUL byte.

### 7.3 Rule contract

- A rule is a pure function over file content / diff: no I/O, no clocks, no randomness — fixture-testable. The contract covers both sides of the evidence: `Rule::check` reads file content, and the defaulted `Rule::check_diff` and `Rule::applies_to_change` read the parsed diff and the post-image content; the harness and `review` perform all diff parsing, so rules stay pure.
- Rules declare applicability with a path predicate (`Rule::applies`); a workflow rule never runs on `*.rs`.
- Every rule ships with at least one positive fixture, one negative fixture, and one anti-fixture (near-miss that must NOT fire). Diff-mode rules gate through `*.diff` fixtures parsed by the harness.
- Layer 0 always runs. No policy key disables a rule or changes its severity; accepted findings go in `furet-suppress.toml` (§10), and the decision layer is advisory (§8.2).

## 8. Layer 1 — Decision model (Clef 2)

### 8.1 Why a decision model

Clef 2 returns typed answers with per-option probabilities natively: one pass, no output tokens billed, zero data retention. The clef-2 context window is 65,536 tokens (probe 2026-12-29). Ambiguous Layer 0 findings are simply *questions* in the same request.

### 8.2 Request sketch

**Transport.** Bearer `CLOUDFLARE_API_TOKEN`, account-ID URL route, body selector `"clef-2"`, envelope `result.answers`. This client is deliberately minimal (clef-2 only, one call, no retry). The weekly Clef watcher in `clouatre-labs/decisions-judge-mcp` (`.github/workflows/clef-watch.yml`) opens an issue there when Cloudflare changes the Clef schemas, models or guidance; that issue lists furet as a client to check. The slash-in-choice-ID rejection (cloudflare/ai#702) is retired as a live fact: re-verified accepted on clef, clef-2 and clef-flash 2026-12-29 (hwo judge, choice criterion `ok/signed`).

**Questions:**

- `needs_human` (noul): `"Should a human reviewer approve this diff before it merges?"`, with `criteria` saying what yes (a wrong diff can cause harm) and no (a routine diff) mean.
- One `choice` question per Layer 0 finding (`finding_0`, `finding_1`, ...): `keep / drop / escalate`, with one-line `criteria` descriptions saying what keep (a real problem worth reporting), drop (wrong, inert, or below severity), and escalate (potentially exploitable or needing human judgment) each mean.
- Clef 2 accepts at most 64 questions per request, so with 64 or more findings only `needs_human` is sent.
- `questions` holds only question specs, because the API rejects extra keys; the wording stamp travels in `state` as `context.wording_version` (`WORDING_VERSION`).

**State:**

- The Layer 0 findings.
- `context`: file count, `risk_area`, and `wording_version`.
- Per file: path, added and removed line counts, `@@` hunk headers, and added lines. A file with no retained added lines degrades to a metadata-only summary.
- Added lines are capped at 4 KiB per file and 32 KiB total; truncation is marked with a boolean.
- The caps exist to keep the state far below the clef-2 context window (65,536 tokens, probe 2026-12-29). Oversized text-only states are rejected with HTTP 422 and never silently truncated; probe 2026-12-29 (hwo#174). Caps live in `src/decision/state.rs` (4 KiB per file, 32 KiB total).
- A token-limit rejection is surfaced as a wrapped error of the form `AiError: AiError: Request requires N tokens; the maximum is M (<uuid>)` (probe 2026-12-29). furet does not parse this message, by design: the state caps keep requests far below the limit.
- Choice answers carry full probabilities per option plus a separate `confidence` field that is not the winning probability (probe 2026-12-29: confidence 0.2242 versus top probability 0.5051). The client derives the signed margin `p(choice) - p(runner-up)` from the probabilities (reported as `min_margin`, §9) and ignores `confidence`. A failed call surfaces the provider's `errors[].message` strings in the warning, followed by the status code on an HTTP error; without a message, the warning is the status on an HTTP error, else the read error or the generic envelope text.

**Risk area.** `decision::classify_risk_area` picks `risk_area` (`none`, `money`, `auth`, `ci`, `data`) deterministically from changed file paths and added lines, in priority order `money > auth > ci > data > none`.

**Redaction.** Added lines and hunk headers are redacted (`[redacted]`) through the Layer 0 secret patterns plus PEM private-key detection before any payload leaves the process:

- Every added line from a private-key `BEGIN` marker through its `END` marker, tracked past the byte caps.
- When no added line holds the `BEGIN` marker (a key rotated in place), lines shaped like a key body: a mixed-case base64 row of 64 to 76 characters, plus the shorter last line after such a row or before a private-key `END` marker.
- Rows inside a public block whose `BEGIN` marker is in the hunk (a certificate) are sent; without that marker they are redacted, as is any other line of that shape.
- A hunk header that quotes a body row is redacted the same way; in a file with any line detected as key text, so is a header that quotes a single base64 token, which can be a key's short last line.

**Redaction limits.** Redaction is best-effort, not a privacy boundary; use `--no-model` for sensitive repos. These pass verbatim: secrets the patterns miss (JSON-embedded, unquoted YAML, `.env` values); key body lines without a `BEGIN` marker that are wrapped at another width, quoted, prefixed, or suffixed; and a short last key line on its own, including one quoted in a hunk header of a file with no detected key line.

**Advisory rule.** Layer 1 is advisory: the per-finding `keep`/`drop`/`escalate` choices are recorded in the local run log only. The model's answers never drop, escalate, or otherwise alter any finding (including an `issue` finding), never change the verdict, and never block the run. The verdict comes only from the deterministic `[risk]` rules: a match yielding `request_changes` / `needs_human` on a finding at/above its `min_severity` fails the gate with exit `1`. The model's `needs_human` probability is reported and has no gating effect.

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

Decision eval (§13): `fixtures/eval/` holds answer envelopes recorded over a synthetic corpus, stamped with `decision::WORDING_VERSION` (mirrored as `context.wording_version` in `state`). They are the baseline for the two replays below; the answers are advisory, so no policy key is tuned from them. The offline replay (`tests/eval_replay.rs`) pins `Policy::default()` (never `policy::load`) and checks the verdict and post-gate findings, which never depend on the model. The weekly Clef-2 live replay (`.github/workflows/eval-drift.yml`) checks the model itself. Both fail on a wording-version mismatch so answers to reworded questions are never silently reused. Envelopes with `expected.error` set are offline-only (they exercise the malformed-call degrade path the live endpoint cannot reproduce) and are skipped before any HTTP call, so they produce no record and never pollute the drift signature. Each drift record carries the live and recorded per-finding choices (`choices` / `choices_expected`, comma-joined `rule_id:choice` strings, where the choice is `keep`, `drop`, `escalate`, or `missing` for an unanswered finding), and drift is any mismatch between the two. The `needs_human` probability is not compared.

### 8.4 Degradation

- No `CLOUDFLARE_API_TOKEN` / `CLOUDFLARE_ACCOUNT_ID` → Layer 0 only. The report prints `decision layer: skipped (no key)`; `--no-model` and a run with no findings print `skipped (--no-model)` and `skipped (no findings)`. Supported mode, not an error.
- Decision call fails or times out (10 s hard limit), or returns a malformed answer (a `needs_human` probability that is not a number in [0, 1], or an unknown per-finding choice) → same as no-key mode with a warning line. No retries, no fallback chain.
- Cloudflare is the only Layer 1 provider at launch; the client is one module (`src/decision/client.rs`), so a second provider is a contained change. Open-weight Clef models (Apache-2.0) are the escape hatch.

## 9. CLI reference

```text
furet review [REFERENCE]     Find defects in the working tree (default), staged diff, or ref range; REFERENCE requires --base
  --base <BASE>              Base ref; alone, diffs BASE...HEAD; with REFERENCE, diffs BASE...REFERENCE
  --staged                   Review only staged changes; conflicts with --base and REFERENCE
  --fail-on <SEV>            Lowest severity that fails the run: info|suggestion|warning|issue (overrides [gate] fail_on in furet.toml)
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
| 1 | Findings at or above `--fail-on`, or `verdict` is `request_changes` / `needs_human` from a config-driven `[risk]` rule (never from Layer 1, §8.2) |
| 2 | Usage or runtime error — including review outside a git repository, a `--base` value that is empty, blank, or starts with `-`, an empty or blank REFERENCE, REFERENCE without `--base`, `--staged` combined with `--base` or REFERENCE, an unparseable diff header, an invalid `furet.toml`, or a corrupt `furet-suppress.toml` (fail-closed targeting never yields a findings verdict) |
| 101 | Rust panic (unwind, §6); a bug, never a normal verdict |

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
- Review gate metadata (present on `review`, omitted on `scan`): `layer` (`"deterministic"` or `"decision"`), `verdict` (`"approve"`, `"request_changes"`, or `"needs_human"` — from deterministic `[risk]` rules only), `risk_area`, and `needs_human` (omitted when Layer 1 did not run; reported only, never gating). Two additive Layer-1 keys, both omitted when not applicable: `input_tokens` (integer, present only on a successful decision call; raw tokens, no price math) and `min_margin` (minimum signed margin `p(choice) - p(runner-up)` across finding decisions; present only when a margin was recorded). `min_margin` is advisory with no default threshold, because no labeled furet margins exist, and the margins of the tick-triage dataset (DOI 10.5281/zenodo.25765909) do not transfer: they are distances to a cutoff and nine-way image choices, not three-way choices on code findings. When a margin was recorded, the text `Decision:` line carries `· min_margin=X.XXX` after `needs_human`.
- Layer 1 outcome (present on `review` JSON): `layer1.status` (`"ran"`, `"failed"`, or `"skipped"`). SARIF carries the same outcome as the run property `layer1Status`; gate outcome is JSON/text-only, never SARIF results.
- Acceptance tracking (present on `review` only when > 0 findings were suppressed): `suppressed` (integer count of findings filtered out by `furet-suppress.toml`), also emitted as the SARIF run property `suppressed`; suppressed findings never appear in `findings` or SARIF `results` and never fail the gate.
- SARIF (`--output sarif`) emits SARIF 2.1.0 with the same findings.

## 10. Configuration

Zero configuration for the default experience. Optional files:

**`furet.toml`** (policy table and `[environments]` protected-environment inventory):

- **Precedence:** first found wins, with no merge between files: `--policy <PATH>` > repo-root `furet.toml` > built-in defaults.
- **`[risk]` entries** override per area: the built-in `money` and `auth` rules remain unless redefined, and an unrecognized area name never matches.
- **Exit 2:** a missing `--policy` path, a `[policy] version` other than 1, invalid TOML, or a wrong type or unknown key in `[environments]`.
- **Warnings:** other unknown keys and invalid `[gate]`/`[risk]` values keep the defaults and warn on stderr.
- **`scan` resolution:** `scan` reads `furet.toml` and `furet-suppress.toml` from the repository containing the scan path, whatever the current directory (outside a repository, `furet.toml` from the scan path).

**`[environments]` in `furet.toml`** is the protected environment inventory for `wf/env-mismatch`; missing or empty is a no-op:

```toml
[environments]
protected = ["production", "staging"]
```

**`furet-suppress.toml`** holds accepted findings for `review` and `scan`, as fingerprints with optional reasons:

```toml
[[findings]]
fingerprint = "0123456789abcdef"
reason = "accepted by owner"
```

- **Fingerprint:** a 16-hex-char FNV-1a hash over rule id, file path, line number, and normalized message (whitespace collapsed), stable across runs and platforms. A finding that moves lines no longer matches and resurfaces (fail closed).
- **Effect:** accepted findings are filtered out, never fail the gate, never reach the Layer 1 call, and are never silently dropped. They are counted in the stderr footer and, for `review`, in the JSON `suppressed` field and SARIF run property `suppressed` (`scan` JSON/SARIF carry no count).
- **Recording:** `review --record` merges the run's findings into the file, sorted by fingerprint and deduplicated, preserving existing reasons; re-record after upgrades or line shifts.
- **Stale entries** (matching no current finding) are reported by `furet scan` over the repository root without `--exclude`, never by `review`; re-record or remove them.
- **File errors:** a missing file is a no-op; a corrupt file fails `review` and `scan` with exit 2; an unknown top-level key warns on stderr and is ignored.
- **Secrets:** `sec/hardcoded-secret` findings are never suppressible, because the redacted message keeps only the first 4 characters and the length, so a fingerprint cannot tell two same-shape keys apart; remove and rotate the secret instead.
- **Exempt paths:** the secret rule skips any path with a component exactly equal to `tests`, `fixtures`, or `lots`, at any depth, to exempt test, fixture, and eval data. There are no globs, substring, or filename matches, so `src/lots.json` and `src/lots.old/main.rs` still trigger. An allowlist of extra exempt components is deferred until a second real consumer appears.

Environment: `CLOUDFLARE_API_TOKEN` + `CLOUDFLARE_ACCOUNT_ID` (Layer 1 only). No `[ai]` section, no provider, no model, no prompt paths, no timeouts.

### 10.1 Telemetry run log

Every `review` run, except one whose arguments fail to parse or whose stdout write fails (including a closed pipe), appends one JSONL row to `${XDG_STATE_HOME:-$HOME/.local/state}/furet/<hostname>.jsonl` (best-effort: a logging failure never changes the exit code, findings, stdout, or stderr). The row's serialized key order is fixed by the field declaration order:

- `timestamp`: ISO-8601 UTC wall-clock time of run start.
- `ts`: Unix seconds of run start.
- `repo`, `base`: `owner/name` from the origin remote (null when absent) and the reviewed base ref (null when unset).
- `head`: full commit id of `REFERENCE`, else `HEAD`; null when it does not resolve or the arguments are rejected.
- `exit_code`: the run's gate exit code (2 for environment errors).
- `decision_layer`: `on` | `skipped` | `failed`; `decision_layer_reason` explains skips.
- `findings`: per-severity counts (`info`, `suggestion`, `warning`, `issue`).
- `fail_on`: the applied gate severity.
- `version`: the furet version that wrote the row.
- `duration_ms`: milliseconds from process start (`mark_start()` in `main`) to the row's append; `0` when the start instant was never stamped. Because the stamp precedes argument parsing, exit-2 environment-error rows carry a duration too.
- `verdict`: the gate verdict, spelled as in `furet.report/v1` JSON (`approve` | `request_changes` | `needs_human`); `none` when the run errored before the gate. This field makes a `needs_human` verdict visible to passive telemetry independently of the exit code.
- `exit_class`: `gate` (the run reached the gate) | `usage` (the invocation's own arguments were rejected, e.g. an empty or option-like `--base`) | `environment` (pre-gate failure: repo root resolution, git, policy or suppress loading).
- `findings_detail`: one entry per Layer 0 finding, trailing all other keys; an empty list when there are no findings. Each entry carries `rule` (rule id) and `severity`, plus `layer1` (`keep` | `drop` | `escalate`) only when the decision layer ran and produced one decision per finding; `layer1` is omitted on every entry when the layer was skipped or failed. Entries carry no file paths, code snippets, or diff content.

## 11. Integration

- **Pre-commit:** `furet review --staged --fail-on issue`
- **Pre-push:** the org `ci-local.sh` hook (clouatre-labs/dotfiles githooks/pre-push) runs `furet scan --fail-on issue .` when the caller stub sets `furet: true`, the same command as the golden CI job; the scan honors `furet-suppress.toml` acceptances and fails closed (exit 2) on a corrupt suppress file.
- **CI:** `furet review --fail-on warning`, or `furet scan --output sarif .` for Code Scanning. No `GITHUB_TOKEN` needed. On untrusted PR heads pass `--no-suppress` and an explicit `--fail-on`: `furet-suppress.toml` and `furet.toml` are read from the PR head, so a PR could suppress its own findings (both `review` and `scan` honor acceptances) or loosen the policy; protect both files with CODEOWNERS.
- **GitHub Action:** none (ADR-6). Install the binary with a plain CI step (README "Run in CI"): a `curl` download from the GitHub Release verified against its `.sha256` sidecar, Homebrew (`clouatre-labs/tap/furet`), or `cargo install furet-cli` (compiles from source). `cargo binstall` works via the pinned `[package.metadata.binstall]` `pkg-url`, but does not verify our `.sha256` sidecars, so it is fine for interactive convenience only; `taiki-e/install-action` falls back to binstall without its own checksum check and is not recommended for CI gates.

## 12. Security, privacy, supply chain

- Layer 0 is local-only by construction: no network code in `rules/`, `diff/`, or `report.rs`; enforced by the offline test suite.
- Layer 1 sends the §8.2 request state to Cloudflare Workers AI under zero data retention. The report header states which layer saw what.
- Secret redaction and byte caps apply before any send, within the limits in §8.2.
- Supply chain: Apache-2.0, REUSE/SPDX headers, signed commits/tags, `cargo deny check advisories licenses` in CI (deny.toml), self-scan (`furet scan --fail-on issue --exclude fixtures .`) in CI, honoring `furet-suppress.toml` acceptances.

## 13. Evaluation and quality gates

1. **Fixture corpus** (`fixtures/`): minimal files/diffs with expected findings, seeded with the aptu missed blockers + 10+ negative fixtures (near-misses included).
2. **Layer 0 gate (CI, keyless):** every fixture assertion must pass on every PR touching `src/`, `tests/`, or `fixtures/`.
3. **Decision layer eval (keyed, weekly):** the Clef-2 live replay over `fixtures/eval/` (§8.3) tracks drift in the per-finding `keep`/`drop`/`escalate` choices and files a deduped tracking issue per drift signature (the drifted cases and their choices).
4. **Latency targets (not gated in CI):** Layer 0 under 500 ms on a 1k-line diff; end-to-end under 10 s with the decision call.

## 14. Milestones

Shipped work is listed in the [releases](https://github.com/clouatre-labs/furet.sh/releases).

**Deferred:**

- **Fuzz harness deletion.** `fuzz/fuzz_targets/parse_diff.rs` covers `furet_cli::diff::parse_unified_diff` and `decision::classify_risk_area`; it stays until its findings are triaged as bugs, not gates.
- **Per-rule timing.** An opt-in `--timing` table on stderr (top-N rules by time, like ESLint `TIMING`), leaving stdout and the JSON schema untouched; only if a real slowness report or rule-regression need appears.

## 15. Risks and mitigations

| Risk | Mitigation |
|---|---|
| Clef 2 quality may shift | Layer 0 carries the product; the model is advisory (§8.2); decision eval tracks drift in the per-finding choices against the answers recorded in `fixtures/eval/` (stamped with `decision::WORDING_VERSION`, which both replays check) |
| Rules produce noise | Anti-fixture per rule; the gate threshold (`--fail-on`, `[gate] fail_on`, default `issue`) changes without a release; `furet-suppress.toml` records accepted findings |
| Numeric rules drift into flaky heuristics | Only narrow, high-precision rules, each with near-miss fixtures; accepted findings go in `furet-suppress.toml` |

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
**Decision.** `risk_area` is classified deterministically; the model reports `needs_human` and a keep/drop/escalate choice per finding; verdicts map to exit codes. Wording versioned (`WORDING_VERSION`); `--post` and unused questions cut (PRs #70–#71). Amended (#266): Layer 1 is advisory (§8.2), and only deterministic `[risk]` rules gate.
**Consequences.** The gate, not posted prose, is the product; `furet.report/v1` is machine-consumable.

### ADR-6 — Rejected alternatives (accepted)

**Context.** Several aptu-era surfaces were candidates; each fails KISS or the audit evidence.
**Decision.** Rejected: server / GitHub App; multi-provider fallback and model-tier routing (root cause 1 — an unmeasured swap is not a fix); the verify pass (root cause 5 — delete-only pressure); incremental marker review (root cause 6 — hides previously-seen blockers); PR posting; the v0.2 question surface beyond `needs_human` + per-finding choices. Amended (#144): a GitHub Action wrapper was first rejected as one more surface to version and secure; it shipped as a single root composite `action.yml`. Amended again (#166): rejected and removed, because it had no consumers (org CI installs furet from the checksum-pinned `tools.lock`), added a surface to version and secure, and a plain CI step (checksum-verified download, then `furet review --no-suppress`) does the same job. Existing `@v0.4.x` pins keep working because release tags are immutable.
**Consequences.** No plugin registry, no provider abstraction, nothing hosted: a binary, shipped prebuilt (Release assets with `.sha256` sidecars and SLSA provenance) and installable via plain CI steps.

### ADR-7 — Library surface internal, semver-checks dropped (accepted)

**Context.** #80 added a `semver-checks` CI gate because the `furet-cli` crate is published with a lib target. #123 found zero external library consumers: agents and scripts consume the CLI binary and `furet.report/v1` JSON, not the Rust API (see PRs #93/#94 on report-struct stability pressure).
**Decision.** Reverse the #80 gate: drop the `semver-checks` job from CI. The lib modules are annotated `#[doc(hidden)]` to mark them internal (kept `pub` for tests and the bin). The public contracts are the CLI surface and `furet.report/v1` JSON, documented in the README Agent Contract section and SPEC §9.
**Consequences.** Less CI to guard and freedom to change internal APIs without semver ceremony; in exchange, no stability promise is made to library consumers, and any future external lib consumer would need a new ADR reintroducing an API contract.
