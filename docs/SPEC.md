# Furet — Product Specification

**Version:** 0.2
**Status:** Active — M0 merged
**Domain:** furet.sh
**License:** Apache-2.0
**Naming (resolved):** repo `clouatre-labs/furet.sh`, crate `furet-cli` (reserved on crates.io at 0.0.1), binary `furet`. crates.io forbids dots in package names, so `furet.sh` cannot be the crate name; `furet` itself is taken by an unrelated Postgres/ClickHouse CLI.
**Predecessors:** `aptu`, `aptu-github-app` (archived on Furet's first stable release)

---

## 1. Summary

Furet is a **local-first code review harness** that finds defects in a diff before a human does, using a two-layer design:

1. **Layer 0 — Deterministic checks.** Regex and pattern-based rules (tree-sitter later) that run offline, with zero API keys, and never miss the defect class they encode.
2. **Layer 1 — Decision model.** A single Clef 2 call (Cloudflare Workers AI) that answers typed questions about the diff with probabilities. No prose generation, no chat JSON, no multi-provider plumbing.

**The one-line pitch:** *Stop asking a chatbot to be a linter.*

## 2. Background: what aptu taught us

Direct lessons carried into this spec (from aptu's audit docs):

| Lesson | Consequence for Furet |
|---|---|
| 97% of aptu usage was PR review; triage was 3% | Furet is review-only. No triage, no issue lint |
| Missed blockers were in checkable families: workflow permissions, environment mismatch, cron windows, fail-open casts, wei arithmetic | Layer 0 ships rules for exactly these families |
| Guidelines biased the model toward empty findings; verification pass could only delete | No guidelines. No verify pass. Policy is code, evaluated in CI |
| Verdict was decorative | Exit codes and gates are the product |
| Model self-reported confidence was unreliable | Probabilities from the decision model, calibrated by the eval suite |
| Multi-provider abstraction, fallback chains, model-tier routing were ~5-6k LOC of compensation | One endpoint, one key, one model. No fallback chain |
| GitHub App (7.3k LOC TS) served 10 known repos | No server component. Furet is a binary and an optional Action wrapper |
| Incremental review needed marker SHAs and compare-API archaeology | Locally, "since last review" is `git diff <rev>` |

## 3. Principles

1. **Deterministic before statistical.** If a rule can be written as code, it is a rule. The model is only asked questions a rule cannot answer.
2. **The cheapest model call is the one you skip.** Layer 0 runs keyless and offline; Layer 1 is one call, and only on diffs that pass Layer 0 hygiene.
3. **Probabilities, not prose.** Output is typed findings with numbers. Templates render text; nothing generates prose.
4. **Policy is code.** Thresholds live in a versioned, testable policy file, not in a prompt.
5. **Local-first.** Reads from the working tree and git. Network is optional and Furet degrades cleanly without it.
6. **Low maintenance surface.** One crate, one model client, no plugin registry, no provider abstraction.

## 4. Goals and non-goals

### Goals

- `furet review` on a branch gives a findings report in seconds, zero configuration.
- Layer 0 alone catches the aptu-blocker families: CI workflow permissions/environments, cron window sanity, fail-open parsing, numeric-constant sanity, secrets, injection markers.
- Layer 1 (Clef 2) supplies risk routing and judgment calls with calibrated probabilities, in a single request.
- CI gating via `--fail-on` and exit codes; SARIF for GitHub Code Scanning.
- Optional posting of findings as PR comments via `gh`, opt-in.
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
| Team in CI | `furet review --fail-on high,critical` as a required check; SARIF upload |
| Reviewer of AI-generated PRs | Gate the class of PRs aptu's AI review failed on |
| Security-minded repo owner | `furet scan --sarif-output` on push, no model key required |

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
├── diff.rs          # git plumbing: unified diff parsing
├── findings.rs      # Finding type, severity, confidence
├── rules/           # Layer 0: one module per rule family
│   ├── hygiene.rs   # size, generated files          (M0, done)
│   ├── secrets.rs   # ported from aptu              (M1)
│   ├── workflow.rs  # permissions, env, cron        (M1)
│   ├── parsing.rs   # fail-open casts               (M1)
│   └── numeric.rs   # constant sanity               (M1)
├── decision.rs      # Layer 1: Clef 2 client         (M2)
├── policy.rs        # policy table load + apply
├── report.rs        # text/JSON/SARIF renderers
├── scan.rs          # whole-tree scan
└── post.rs          # optional gh posting            (M3)
fixtures/            # eval corpus: files + expected findings
tests/
```

## 7. Layer 0 — Deterministic findings engine

### 7.1 Finding type

Implemented in `src/findings.rs` (M0): `rule_id`, `severity` (Info | Suggestion | Warning | Issue), `confidence` (Certain | High | Medium, rule-authored, never model-authored), `file`, `line`, `message`, `remediation`, `authority` (CWE/OWASP/docs URL), `origin` (Rule | Decision). Every finding carries pre-written remediation and an authority URL. No pipeline stage lets a model write finding text.

### 7.2 Launch rule families

| Family | Rule examples | Notes |
|---|---|---|
| **CI workflows** | `wf/missing-permission` (workflow uses `gh pr …` without `pull-requests: write`), `wf/pull-request-target` (untrusted-code checkout in `pull_request_target`), `wf/cron-window` (schedule windows that cannot fire), `wf/env-mismatch` (workflow environment not declared in `.furet/environments.toml`) | Encodes aptu blockers |
| **Fail-open parsing** | `parse/fail-open-cast` (TS `as` / Rust `as` casts permissive-first), `parse/unknown-to-permissive` (match arms mapping unknown input to the live/enabled branch) | Regex-based at PoC; tree-sitter later |
| **Numeric sanity** | `num/constant-order-of-magnitude` (wei/decimals-style conversions), `num/percent-bounds` | Narrow, high-precision rules only |
| **Secrets** | port of aptu `security/patterns.json` (AWS, tokens, keys, `.env`) | Ported and tested in aptu |
| **Diff hygiene** | `hygiene/generated-file`, `hygiene/oversize-file` | M0, done. Gates Layer 1 |

### 7.3 Rule contract

- A rule is a pure function over file content / diff: no I/O, no clocks, no randomness — fixture-testable.
- Rules declare applicability by path glob; a workflow rule never runs on `*.rs`.
- Every rule ships with at least one positive fixture, one negative fixture, and one anti-fixture (near-miss that must NOT fire).
- Layer 0 always runs. `severity: issue` rules cannot be disabled without an explicit, commented policy override that Furet prints in the report.

## 8. Layer 1 — Decision model (Clef 2)

### 8.1 Why a decision model

Clef 2 returns typed answers with per-option probabilities natively: one pass, no output tokens billed, zero data retention, 65k-token context. Ambiguous Layer 0 findings are simply *questions* in the same request.

### 8.2 Request sketch

Transport verified against our production Clef client (clouatre-labs/decisions-judge-mcp, `providers/clef.mjs`): Bearer `CLOUDFLARE_API_TOKEN`, account-ID URL route, body selector `"clef-2"`, envelope `result.answers`.

Core questions (stamped `wording_version: 1` on the questions envelope; bump when instruction text changes): `risk_area` (choice: none/money/auth/ci/data/other), `needs_human` (noul; "Should a human reviewer approve this diff before it merges?"), `impact_severity` (score: routine/degraded/severe), `blocker_confirm` (noul over Layer 0 findings), plus informational noul questions `money_paths`, `idempotency_risk`, `missing_dependency`, `schedule_conflict` — reported but never gating. Per ambiguous Layer 0 finding, one generated `choice` question: `keep / drop / escalate`.

State: metadata-only summaries plus each file's added lines — redacted through the Layer 0 secret patterns (`[redacted]`) before any payload leaves the process, byte-capped at 4 KiB per file / 32 KiB total; truncation is marked with a boolean. Files with no retained added lines degrade to metadata-only summaries. A `needs_human` verdict at/above the threshold fails the gate: exit 1, same as a findings-severity breach.

### 8.3 Policy table (furet.toml, versioned)

```toml
[policy]
version = 1

[gate]
fail_on = ["issue"]
needs_human_threshold = 0.65
escalate_threshold = 0.75

[risk]
money = { verdict = "request_changes", min_severity = "warning" }
auth  = { verdict = "request_changes", min_severity = "warning" }
```

The policy table is the only behavior-tuning surface: data, not prompt text, diffed in PRs like code, exercised by the eval suite. No prompt overrides, no model tier settings.

Calibration loop (SPEC §15): record answer envelopes over the synthetic corpus in `fixtures/eval/`, replay them through `decision::parse_answers` and the verdict gate in `tests/eval_replay.rs` (pinned to `Policy::default()`, never `policy::load`), and tune `[gate]` thresholds from the results. Each envelope is stamped with the question wording it was recorded against (`decision::WORDING_VERSION`, mirrored as `context.wording_version` in the state and as `wording_version` on both decision-layer JSONL lines in the nightly eval); a replay against a different wording fails with a re-record instruction, so threshold changes never silently reuse answers to reworded questions.

### 8.4 Degradation

- No `CLOUDFLARE_API_TOKEN` / `CLOUDFLARE_ACCOUNT_ID` → Layer 0 only. The report prints `decision layer: skipped (no key)`. Supported mode, not an error.
- Decision call fails or times out (10 s hard limit) → same as no-key mode with a warning line. No retries, no fallback chain.
- Cloudflare is the only Layer 1 provider at launch; the client is ~200 LOC, so a second provider is a contained change. Open-weight Clef models (Apache-2.0) are the escape hatch.

## 9. CLI reference (v0.1)

```text
furet review [REF]         Find defects in the diff between <ref> (default: merge-base with default branch) and the working tree
  --base <REF>             Base ref; alone, diffs REF...HEAD (PR-style); with REF, diffs REF...REF
  --staged                 Review only staged changes
  --fail-on <SEV,...>      Exit 1 when findings at these severities exist (default: issue)
  --output text|json|sarif Output format (default: text)
  --post                   Post the report as a PR comment via gh (requires --pr and gh auth)
  --no-model               Force Layer 0 only
  --policy <PATH>          Policy table override

furet scan [PATH]          Layer 0 over a whole tree (no diff, no model). Default: "."
  --fail-on <SEV,...>      Same semantics as review
  --exclude <PREFIX>       Repeatable path excludes
  --sarif-output <PATH>    SARIF for GitHub Code Scanning

furet policy validate      Validate the policy table and print the effective config
furet rules list           List rule IDs, severities, and override status
```

### Exit codes

| Code | Meaning |
|---|---|
| 0 | No findings at or above `--fail-on` |
| 1 | Findings at or above `--fail-on` (the CI gate) |
| 2 | Usage or environment error |

### Report format (text)

```text
furet review — 12 files, +482/−91 — decision layer: on

ISSUE    wf/missing-permission  .github/workflows/payout.yml:31
         `gh pr create` requires `pull-requests: write`; the workflow declares none.
         Fix: add permissions: { pull-requests: write }.
         https://docs.github.com/...

Decision: risk_area=money (0.94) · needs_human=0.88 → verdict: REQUEST CHANGES
Gate: exit 1 (2 issue findings ≥ fail-on threshold)
```

JSON and SARIF mirror the same data, one schema, versioned (`"schema": "furet.report/v1"`).

## 10. Configuration

Zero configuration for the default experience. The only optional config file is the policy table (`furet.toml` in repo root, or `~/.config/furet/policy.toml`); repo root wins. Environment: `CLOUDFLARE_API_TOKEN` + `CLOUDFLARE_ACCOUNT_ID` (decision layer only), `gh` (only for `--post`). No `[ai]` section, no provider, no model, no prompt paths, no timeouts.

## 11. Integration

- **Pre-commit / pre-push:** `furet review --staged --fail-on issue`
- **CI:** `furet review --fail-on warning`, optional SARIF upload to Code Scanning. No `GITHUB_TOKEN` needed for the review itself.
- **GitHub Action (optional, later):** thin `action.yml` wrapping the installed binary.
- **Posting:** `--post` shells out to `gh pr comment`. Explicit opt-in; nothing posts on its own.

## 12. Security, privacy, supply chain

- Layer 0 is local-only by construction: no network code in `rules/`, `diff.rs`, or `report.rs`; enforced by the offline test suite.
- Layer 1 sends the diff to Cloudflare Workers AI under zero data retention. The report header states which layer saw what.
- Secret redaction on diff assembly, byte caps before any send.
- Supply chain: Apache-2.0, REUSE/SPDX headers, signed commits/tags, cargo-deny advisories, SARIF self-scan in CI.

## 13. Evaluation and quality gates

1. **Fixture corpus** (`fixtures/`): minimal files/diffs with expected findings, seeded with the aptu missed blockers + 10+ negative fixtures (near-misses included).
2. **Layer 0 gate (CI, keyless):** every fixture assertion must pass on every PR touching `rules/` or `policy/`. This replaces the deleted verification pass.
3. **Decision layer eval (keyed, on demand):** run the corpus through the full pipeline; score correct vs confidently-wrong verdicts; a drop ≥ 10 points flags model or policy.
4. **Latency budget:** Layer 0 under 500 ms on a 1k-line diff; end-to-end under 10 s with the decision call.

## 14. Milestones

| Milestone | Deliverable | Exit criteria | Status |
|---|---|---|---|
| **M0 — Skeleton** | Crate `furet-cli`, CLI shape, diff plumbing, Finding/report/SARIF, `scan` end-to-end, hygiene rules | `furet scan` returns findings; fixtures in CI | **Done** (PR #2) |
| **M1 — Layer 0 launch rules** | `workflow`, `parsing`, `numeric`, `secrets` families; fixture corpus incl. aptu blockers | Layer 0 fixture gate green; zero false positives on negative fixtures | **Done** |
| **M2 — Decision layer** | `decision.rs`, `furet.toml` policy, verdict/gate wiring | Keyed eval runs; degradation verified | **Done** |
| **M3 — Polish** | `--post` (gh PR comment, explicit opt-in), per-finding keep/drop/escalate via explicit model choice with `[gate] escalate_threshold` for blocker confirmation, `furet-scan` CI self-scan job with SARIF artifact | Self-scan green on this repo; posting failure is warning-only | **Done** |
| **Release engineering (v0.1.0)** | crates.io 0.1.0 publish (trusted publishing, tag-driven `release.yml`), Homebrew formula in `clouatre-labs/homebrew-tap`, aptu repo archival | v0.1.0 shipped on crates.io and Homebrew | **Done** |
| **Nightly eval** | `.github/workflows/nightly.yml`: fixture-gate threshold check, per-rule metrics JSONL artifact, decision-layer eval when credentials exist | Nightly run green; metrics artifact published daily | **Done** |
| **Deferred — remaining release engineering** | docs page, SLSA provenance | post-0.1.0 | Explicitly deferred |

## 15. Risks and mitigations

| Risk | Mitigation |
|---|---|
| Clef 2 quality may shift | Layer 0 carries the product; decision eval tracks drift; thresholds tune without code. Calibration loop: record (`fixtures/eval/`, stamped with `decision::WORDING_VERSION`) → replay (`tests/eval_replay.rs`, pinned `Policy::default()`, stale-wording guard) → tune `[gate]` thresholds in `furet.toml`. Nightly metrics JSONL groups decision lines by `wording_version` |
| Rules produce noise | Anti-fixture per rule; `--fail-on` defaults to `issue`; severity is policy, reversible without a release |
| Numeric rules drift into flaky heuristics | Only narrow, high-precision rules; plausible false positives are `suggestion`, never a gate |
| furet name collisions | Resolved: crate `furet-cli` (reserved), Homebrew formula name free, binary `furet` |

## 16. Resolved decisions

1. **Crate name:** `furet-cli`; binary `furet`; repo `furet.sh`. crates.io disallows dots (Cargo Book); `furet` was taken 2026-11-30 by an unrelated CLI. `furet-cli` 0.0.1 published as placeholder; 0.1.0 shipped 2026-12-14 via tag `v0.1.0`.
2. **Parsing rules at PoC:** regex-based (KISS); tree-sitter grammars deferred until regex precision is measured against the fixture corpus.
3. **SARIF input merge:** out of scope for PoC; `furet scan` stays strictly first-party findings.
4. **Policy precedence:** repo-root `furet.toml` wins over `~/.config/furet/policy.toml`; no merge semantics.
5. **Decision-layer caching:** deferred; re-reviews are cheap enough at PoC scale.
