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
   - Register every new or renamed page in **both** `docs/README.md` and `docs/SUMMARY.md` (enforced by `cargo xtask release-check`).
4. Add or update CLI integration tests under `crates/uirapia-cli/tests/` so documented flags and outputs stay executable.
