<!-- SPDX-License-Identifier: Apache-2.0 -->

## Linked Issue

Closes #

## Summary & ADR

- Summarize the change concisely.
- Link any Architecture Decision Record (`docs/adr/XXXX-*.md`) if applicable.

## Verification & Governance Checklist

- [ ] Linked to an open English GitHub Issue (`Closes #<id>` or `Refs #<id>`) per `GOVERNANCE.md`
- [ ] All commits signed off with Developer Certificate of Origin (`git commit -s`)
- [ ] Every modified/added source, rule, ADR, and skill file carries `Apache-2.0` SPDX metadata (`deny.toml` clean)
- [ ] `cargo xtask verify` passes locally (formatting, Clippy `-D warnings`, workspace tests, `sync-agents --check`)
- [ ] Automated tests added for new functionality and regression tests added for bug fixes (`>= 80%` workspace statement coverage preserved)
- [ ] Untrusted input boundaries, size/depth bounds, and paired `safe`/`unsafe` tests verified (`cargo run -p uirapia -- scan .` reports `0` findings)
- [ ] Release binary footprint checked against the `< 20 MiB` budget (`cargo build --release -p uirapia`, when Rust code changed)
- [ ] `CHANGELOG.md` (`## [Unreleased]`) and Diátaxis `docs/` updated where user-facing behavior changed
