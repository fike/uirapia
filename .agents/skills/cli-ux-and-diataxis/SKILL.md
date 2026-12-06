---
name: cli-ux-and-diataxis
description: "Validates CLI ergonomics (stdout/stderr separation, NO_COLOR, exit codes) and updates Diataxis documentation in docs/. Use when changing CLI commands, flags, or user docs."
license: Apache-2.0
---

# CLI UX Ergonomics & Diátaxis Documentation

## Steps

1. Verify stream discipline in `crates/uirapia-cli`:
   - Structured output (`--format sarif|json`) writes **only** to `stdout`.
   - Progress spinners, warnings, and diagnostics write to `stderr`.
   - Respect `NO_COLOR` (non-empty) and `TERM=dumb` by disabling ANSI styling.
2. Verify exit code semantics: `0` (clean), `1` (security findings blocking gate), `2` (CLI/config usage error), `3` (internal engine failure).
3. Place documentation in the matching **Diátaxis** directory under `docs/`:
   - `docs/tutorials/` (learning), `docs/how-to/` (task recipes), `docs/reference/` (flags/schemas), `docs/explanation/` (architecture).
4. Add or update CLI integration tests under `tests/` so documented flags and outputs stay executable.
