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

## Verification & Governance Checklist

- [ ] Linked to an open English GitHub Issue (`Closes #<id>` or `Refs #<id>`) per `GOVERNANCE.md`
- [ ] Single logical change (passes the `git revert` test; pure refactors separated from behavior changes where practical; `Refs #<umbrella>` used for tracking issues)
- [ ] All commits signed off with Developer Certificate of Origin (`git commit -s`)
- [ ] Every modified/added source, rule, ADR, and skill file carries `Apache-2.0` SPDX metadata (`deny.toml` clean)
- [ ] `cargo xtask verify` passes locally (formatting, Clippy `-D warnings`, workspace tests, `sync-agents --check`)
- [ ] Automated tests added for new functionality and regression tests added for bug fixes (`>= 80%` workspace statement coverage preserved)
- [ ] Untrusted input boundaries, size/depth bounds, and paired `safe`/`unsafe` tests verified (`cargo run -p uirapia -- scan .` reports `0` findings)
- [ ] Release binary footprint checked against the `< 20 MiB` budget (`cargo build --release -p uirapia`, when Rust code changed)
- [ ] Conflict-free changelog fragment added in `changelog.d/<issue>.<category>.md` (or `N/A` for non-user-facing chores) and Diátaxis `docs/` updated where user-facing behavior changed
