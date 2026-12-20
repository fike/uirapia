<!-- SPDX-License-Identifier: Apache-2.0 -->

## Linked Issue

Closes #

## Summary & ADR

- Summarize the change concisely.
- Link any Architecture Decision Record (`docs/adr/XXXX-*.md`) if applicable.

## Regression & Adversarial Test Evaluation

- **Defect Reproduction (Red→Green):** Name the regression test(s) that fail prior to the fix (or `N/A — <reason>` for docs/chore PRs).
- **4-Layer Matrix Coverage** (check applied layers or note `N/A`):
  - [ ] Unit / E2E (`cli_smoke.rs`) — host-isolated (no reliance on host `~/.gitconfig` or ambient env)
  - [ ] Property-based (`proptest`) — parser/range/UTF-16/JSONC/fingerprint invariants
  - [ ] Corpus `safe`/`unsafe` (`testdata/corpus/`, `0 FP` gate)
  - [ ] Fuzz target (`fuzz/fuzz_targets/`) &/or `cargo mutants` boundary check

## Documentation & Knowledge Impact

- **Updated / Improved Docs:** List exact documentation files updated or improved (or `N/A — <reason>` for internal-only changes).
- **4-Surface Documentation Matrix** (check evaluated/applied surfaces or note `N/A`):
  - [ ] **Diátaxis User & Security Docs (`docs/`):** tutorials, how-to recipes, reference (`cli.md`, `rules.md`, `configuration.md`, `releases.md`), explanation/glossary (`appsec-concepts-and-glossary.md`), and security docs (`threat-model.md`, `assurance-case.md`)
  - [ ] **Rust Public API Docs (`rustdoc`):** `///` / `//!` doc comments and runnable doc-tests for new or modified public items in `crates/`
  - [ ] **Navigation, Website & Agentic Docs:** `docs/SUMMARY.md`, `docs/README.md`, `README.md`, `site/`, and `integrations/agent-pack/` skills when flags, rules, or MCP tools change
  - [ ] **Continuous Didactic Improvement:** left touched docs clearer than found (copy-pasteable CLI or before/after examples, scannable bullets/tables, troubleshooting/edge-case notes, acronyms expanded/linked on first use; `cargo xtask check-docs` & `cargo xtask build-site` verified when `docs/` or `site/` changed)

## Verification & Governance Checklist

- [ ] Linked to an open English GitHub Issue (`Closes #<id>` or `Refs #<id>`) per `GOVERNANCE.md`
- [ ] Single logical change (passes the `git revert` test; pure refactors separated from behavior changes where practical; `Refs #<umbrella>` used for tracking issues)
- [ ] All commits signed off with Developer Certificate of Origin (`git commit -s`)
- [ ] Every modified/added source, rule, ADR, and skill file carries `Apache-2.0` SPDX metadata (`deny.toml` clean)
- [ ] `cargo xtask verify` passes locally (formatting, workspace + `fuzz/` Clippy `-D warnings`, workspace & rule-catalog parity tests, `docs/` links, `site/` hygiene, `changelog.d/` check, `sync-agents --check`)
- [ ] Automated tests added for new functionality and regression tests added for bug fixes (`>= 80%` workspace statement coverage preserved)
- [ ] Untrusted input boundaries, size/depth bounds, and paired `safe`/`unsafe` tests verified (`cargo run -p uirapia -- scan .` reports `0` findings)
- [ ] Release binary footprint checked against the `< 20 MiB` budget (`cargo build --release -p uirapia`, when Rust code changed)
- [ ] Conflict-free changelog fragment added in `changelog.d/<issue>.<category>.md` (or `N/A` for non-user-facing chores)
- [ ] `## Documentation & Knowledge Impact` completed above (all 4 documentation surfaces evaluated, or explicit `N/A — <reason>` provided)
