# Roadmap

Released: v0.1.0 through v0.5.7 (2026-12-14 to 2026-12-26) introduced the Layer 0 rule families (`hygiene`, `workflow`, `parsing`, `numeric`, `secrets`) with a fixture-gated corpus, diff targeting and unified diff parsing, text/JSON/SARIF reporting with exit-code gating, `furet-suppress.toml` acceptance tracking, the `furet.toml` policy table and gate, Layer 1 Clef decision verdicts with typed keep/drop/escalate, the CI self-scan (`furet-scan`), and SLSA-provenanced prebuilt releases (SPEC §14).

Current: splitting oversized modules below the 400-line hygiene threshold and re-recording the eval corpus against the live baseline.

Next, within SPEC §14 scope:

- Docs page, the only deferred release-engineering item (post-0.5.7).
- Keep the fuzz harness on `parse_unified_diff` and `classify_risk_area` until findings triage justifies deletion (SPEC §14).
- Optional per-rule `--timing` on stderr, only on a real slowness report (SPEC §14).

Work is tracked as issues and milestones; SPEC §14 records resolved milestones and explicit deferrals.
