# Security policy

## Reporting a vulnerability

Do not open a public GitHub issue for security vulnerabilities.

Report vulnerabilities via [GitHub private security advisory](../../security/advisories/new).
This keeps the report confidential until a fix is ready.

Include in your report:

- Description of the vulnerability and its potential impact
- Steps to reproduce or proof-of-concept
- Affected versions or components
- Any suggested mitigations (optional)

## Disclosure process

1. You submit a private advisory.
2. Maintainers acknowledge receipt within 5 business days.
3. Maintainers investigate and develop a fix.
4. A patched release is published.
5. The advisory is made public after the patch is available.

Reporters who follow this process will be credited in the advisory unless they request otherwise.

## Assurance case

Controls in this repository and release pipeline support these claims:

- **Memory and injection safety.** Written entirely in memory-safe Rust; no dynamic code execution and no shell interpolation. Inputs are typed (`clap`) and parsed (`serde`); the only external processes are `git` and `hostname`, spawned with argument vectors, never through a shell, so diff content is data, never a command.
- **Deterministic findings.** Layer 0 rules are fixture-gated: each rule change must pass its positive, negative, and near-miss fixtures, so a rule can only report the defect class it encodes. Accepted findings are recorded in `furet-suppress.toml` as fingerprints of rule, path, line, and message, so line drift invalidates them; secret findings cannot be suppressed.
- **Failure containment.** Without API keys the CLI degrades to Layer 0 only; Layer 1 adds a single Clef call whose answers (keep/drop/escalate) are advisory and never change findings or the verdict; only the `--fail-on` severity and the deterministic `[risk]` rules gate (SPEC §8, §9).
- **Supply chain.** Every dependency is pinned in `Cargo.lock`; release builds use `--locked`; `cargo-deny` checks advisories and licenses in CI; Renovate proposes updates; Actions are SHA-pinned and scanned with zizmor in CI.
- **Release integrity.** Release tags are GPG-signed; binaries carry SHA-256 sidecars and SLSA build provenance (`actions/attest-build-provenance`); crates.io publishing uses OIDC trusted publishing from the `release` Environment; the Homebrew formula pins the SHA-256 read from each release asset's `.sha256` sidecar.
- **Credential hygiene.** Layer 0 is keyless by design; the Clef API key is supplied at runtime via environment variables; no credentials in the tree; CI runs a secret scan.
- **Change control.** Branch rulesets require signed commits, the DCO check, and the aggregate `CI Result` check.

Residual risk: Clef model output is advisory; Layer 0 findings and gate decisions run in tested, fixture-gated code (`src/rules/`, `src/policy/`), and Layer 1 usage rows are logged for audit (`src/telemetry/`).

Security self-review conducted 2026-12-26 covering trust boundaries, attack surface, inputs, and supply chain; findings folded into the controls above; no exploitable vulnerabilities identified.

## Scope

This policy applies to code and configuration in this repository.
Dependencies with known vulnerabilities should be reported to their respective upstream projects.
