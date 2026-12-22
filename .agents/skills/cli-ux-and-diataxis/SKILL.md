---
name: cli-ux-and-diataxis
description: "Validates CLI, LSP, and MCP ergonomics (stdout/stderr separation, NO_COLOR, exit codes, terminal sanitization, and executable tests) and routes doc updates to tech-writer-docs."
license: Apache-2.0
---

# CLI, LSP & MCP Developer Experience (DX)

## Steps

1. Verify stream discipline in `crates/uirapia-cli`:
   - Structured output (`--format sarif|json|cyclonedx|openvex` and `text` findings) writes **only** to `stdout`.
   - Progress spinners, warnings, scan summaries, and diagnostics write to `stderr`.
   - Respect `NO_COLOR` (non-empty) and `TERM=dumb` by disabling ANSI styling, and sanitize control/BiDi characters from terminal paths and messages.
2. Verify CLI parsing and exit code semantics:
   - Support consistent `--flag=value` and `-o`/`--output` handling where exposed.
   - Preserve exit codes: `0` (clean), `1` (security findings blocking gate / `plugin verify` mismatch), `2` (CLI/config/rule/plugin-run validation error), `3` (internal engine failure).
3. Verify `uirapia-lsp` and `uirapia-mcp` diagnostics stay actionable, workspace-confined, bounded, and consistent with CLI semantics.
4. For Diátaxis `docs/`, `docs/SUMMARY.md`, `site/`, and the **4-Surface Documentation Matrix**, follow [tech-writer-docs](../tech-writer-docs/SKILL.md) in the same PR.
5. Add or update executable integration tests under `crates/uirapia-cli/tests/` (such as `cli_docs_quickstart_matches_live_init_and_text_output_format` and `cli_docs_rules_catalog_and_site_pill_match_live_rules`) so contracts stay enforced inside `cargo xtask verify`.
