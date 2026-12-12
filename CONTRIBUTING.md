# Contributing to Uirapia

<!-- SPDX-License-Identifier: Apache-2.0 -->

Welcome! Uirapia is built following **The Apache Way**, **OpenSSF Best Practices**, and an **Agentic-First Software Engineering** workflow compatible with all major AI Code Agents (Antigravity/Gemini CLI, Claude Code, Cursor, GitHub Copilot, OpenAI Codex, OpenCode, and others).

## 1. Licensing & Developer Certificate of Origin (DCO)

All contributions—whether authored by humans, AI Code Agents, or both—are licensed under the **Apache License, Version 2.0** ([LICENSE](./LICENSE)).
- Every source file, rule, and `SKILL.md` must carry `SPDX-License-Identifier: Apache-2.0` (or `license: Apache-2.0` in YAML frontmatter).
- Sign off commits (`git commit -s`) certifying compliance with the [Developer Certificate of Origin (DCO) v1.1](https://developercertificate.org/).
- Dependencies must pass `cargo deny check` ([deny.toml](./deny.toml)); copyleft (`GPL`, `AGPL`, `LGPL`) or source-available (`SSPL`, `Elastic-2.0`, `BSL`) crates are strictly forbidden.

## 2. Issue-First Workflow & ADRs / RFDs

Follow [`GOVERNANCE.md`](./GOVERNANCE.md) and [`ROADMAP.md`](./ROADMAP.md) for project-wide governance, milestones, and issue tracking:
- **Start with an English GitHub Issue:** Open or claim an issue via [`.github/ISSUE_TEMPLATE/`](./.github/ISSUE_TEMPLATE/) before starting non-trivial work, and reference it in your PR (`Closes #<id>` or `Refs #<id>`). *(Never report suspected security vulnerabilities in public issues—follow [`SECURITY.md`](./SECURITY.md).)*
- **ADRs for Design Decisions:** Non-trivial architectural changes, new workspace crates, public CLI/SARIF/MCP contract changes, or heavy dependencies require an **Architecture Decision Record** in [`docs/adr/`](./docs/adr/) before or alongside implementation. Agents can use the `write-adr-rfd` skill in [`.agents/skills/write-adr-rfd/SKILL.md`](./.agents/skills/write-adr-rfd/SKILL.md).

## 3. Coding Standards & Automated Enforcement

- **Rust (`crates/`, `xtask/`, `fuzz/`):** Follow the official [Rust Style Guide](https://doc.rust-lang.org/nightly/style-guide/) and [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/). Style and safety rules are enforced automatically on every PR via `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings`, together with compiler-enforced `#![forbid(unsafe_code)]` and `deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)`.
- **POSIX Shell (`install.sh`):** Follow strict POSIX `sh` (`set -eu`) conventions without bashisms or unquoted variable expansions.
- **Static Web & `mdBook` (`site/`):** Maintain semantic HTML (`<caption>` inside data tables, `<h2>` inside `<dialog>`, runnable-only `Copy` targets, root-scoped `/uirapia/...` paths in `404.html`), keyboard/screen-reader accessibility, zero-CDN defensive DOM-only JavaScript (forbidding `.innerHTML`, `.outerHTML`, `eval()`, `new Function()`, and external `http(s)://` / `@latest` imports), and `PRODUCT.md`/`DESIGN.md` parity. Landing-page binary claims stay aligned with the latest published release tag (cut a patch/minor tag when new CLI capabilities change published artifacts).

## 4. Mandatory Automated Testing & Coverage Policy

- **New Functionality Policy:** Every contribution adding major new functionality, CLI flags, protocol tools, lockfile parsers, or detection rules **MUST** include automated unit, integration, or paired `safe`/`unsafe` corpus tests in the same Pull Request.
- **Bug-Fix Regression Policy:** Every bug fix **MUST** include an automated regression test reproducing the defect (exceeding the OpenSSF Silver `>= 50%` regression-test threshold).
- **Statement Coverage Gate (`>= 80%`):** Workspace line/statement coverage measured by `cargo llvm-cov --workspace --exclude xtask --summary-only --fail-under-lines 80` **MUST** remain at or above `80%` in CI.

## 5. Verification Gate (Mandatory Before Every PR)

Run the single deterministic verification gate:

```bash
cargo xtask verify
```

This checks:
1. Formatting (`cargo fmt --all -- --check`)
2. Strict compiler & Clippy lints (`cargo clippy --workspace --all-targets -- -D warnings`)
3. Unit, integration, and corpus precision tests (`cargo test --workspace`)
4. Multi-agent configuration parity (`cargo xtask sync-agents --check`)
5. SPDX Apache-2.0 headers & `AGENTS.md` token/byte budget limits
6. Supply-chain & license policy verification (`cargo deny check` when `cargo-deny` is installed)

For documentation navigation ([`docs/README.md`](./docs/README.md)) and release preparation, also run `cargo xtask release-check` (or `cargo xtask release-check --tag vX.Y.Z` on the release-cut branch) following the [Pre-Release Readiness Checklist](./docs/reference/releases.md#4-pre-release-readiness-checklist).

## 6. Working with AI Code Agents

- Read [`AGENTS.md`](./AGENTS.md) for global repository constraints.
- Canonical subagents live in [`.agents/subagents/`](./.agents/subagents/) and canonical skills in [`.agents/skills/`](./.agents/skills/).
- Never hand-edit generated files in `.claude/agents/`, `.cursor/`, or `.github/agents/`; edit `.agents/` and run:
  ```bash
  cargo xtask sync-agents
  ```
