---
name: cli-ux-and-diataxis
description: "Validates CLI ergonomics (stdout/stderr separation, NO_COLOR, exit codes) and updates Diataxis documentation in docs/. Use when changing CLI commands, flags, or user docs."
license: Apache-2.0
---

# CLI UX Ergonomics & Diátaxis Documentation

## Steps

1. Verify stream discipline in `crates/uirapia-cli`:
   - Structured output (`--format sarif|json|cyclonedx|openvex` and `text` findings) writes **only** to `stdout`.
   - Progress spinners, warnings, scan summaries, and diagnostics write to `stderr`.
   - Respect `NO_COLOR` (non-empty) and `TERM=dumb` by disabling ANSI styling.
2. Verify exit code semantics: `0` (clean), `1` (security findings blocking gate / `plugin verify` mismatch), `2` (CLI/config/rule/plugin-run validation error), `3` (internal engine failure).
3. Place documentation in the matching **Diátaxis** directory under `docs/`:
   - `docs/tutorials/` (learning), `docs/how-to/` (task recipes), `docs/reference/` (flags/schemas), `docs/explanation/` (architecture & concepts), plus `docs/security/` and `docs/adr/`.
   - Evaluate all **4 documentation surfaces** in the **same PR** (recording exact files or `N/A — <reason>` in `## Documentation & Knowledge Impact`): affected Diátaxis `docs/` (`cli.md`, `rules.md`, `how-to/`, `explanation/`, `security/threat-model.md`), `rustdoc` comments/doc-tests on modified public APIs, navigation/`site/`/`integrations/agent-pack/` when flags/commands/MCP tools change, and continuous didactic improvement (scannable bullets, decision tables, concrete examples, expanded acronyms—never dense parenthetical walls).
   - Register every new or renamed page in **both** `docs/README.md` and `docs/SUMMARY.md` (enforced continuously by `cargo xtask check-docs` and `cargo xtask verify`).
4. Add or update executable CLI integration tests under `crates/uirapia-cli/tests/` (such as `cli_docs_quickstart_matches_live_init_and_text_output_format` and `cli_docs_rules_catalog_and_site_pill_match_live_rules`) so docs stay enforced inside `cargo xtask verify`.
