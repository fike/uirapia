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
- **Two-Tier Issues (Umbrella vs. Atomic):** Use an **Umbrella / Tracking Issue** (`Refs #<umbrella>`) to coordinate multi-issue audits or cross-crate initiatives, and open or claim **one atomic English GitHub Issue per distinct bug, root cause, or feature** via [`.github/ISSUE_TEMPLATE/`](./.github/ISSUE_TEMPLATE/) before starting non-trivial work (avoid catch-all crate issues). *(Never report suspected security vulnerabilities in public issues—follow [`SECURITY.md`](./SECURITY.md).)*
- **One Logical Change per PR (`git revert` Test):** Pair each atomic issue with a focused PR (`Closes #<id>`). Apply the **`git revert` test**: if reverting the PR would undo unrelated work, split it. Separate pure preparatory refactors from behavior changes into a preceding PR where practical, and use multiple `Closes #<id>` tags only when issues share the same root cause or are duplicates.
- **Clean `main` History & Release Isolation:** Maintainers default to **Squash-and-merge** for atomic PRs (preserving DCO `Signed-off-by` trailers) so every commit on `main` compiles, passes `cargo xtask verify`, and stays `git bisect`-safe. Release-cut PRs (`chore/release-vX.Y.Z`) stay strictly separated from functional changes. When altering public struct fields or shared signatures across parallel PRs, verify callers across `crates/`, `fuzz/`, and `xtask/` locally via `cargo xtask verify`.
- **ADRs for Design Decisions:** Non-trivial architectural changes, new workspace crates, public CLI/SARIF/MCP contract changes, or heavy dependencies require an **Architecture Decision Record** in [`docs/adr/`](./docs/adr/) before or alongside implementation. Agents can use the `write-adr-rfd` skill in [`.agents/skills/write-adr-rfd/SKILL.md`](./.agents/skills/write-adr-rfd/SKILL.md).

## 3. Coding Standards & Automated Enforcement

- **Rust (`crates/`, `xtask/`, `fuzz/`):** Follow the official [Rust Style Guide](https://doc.rust-lang.org/nightly/style-guide/) and [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/). Style and safety rules are enforced automatically on every PR via `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings`, together with compiler-enforced `#![forbid(unsafe_code)]` and `deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)`.
- **POSIX Shell (`install.sh`):** Follow strict POSIX `sh` (`set -eu`) conventions without bashisms or unquoted variable expansions.
- **Static Web & `mdBook` (`site/`):** Maintain semantic HTML (`<caption>` inside data tables, `<h2>` inside `<dialog>`, runnable-only `Copy` targets, root-scoped `/uirapia/...` paths in `404.html`), keyboard/screen-reader accessibility, zero-CDN defensive DOM-only JavaScript (forbidding `.innerHTML`, `.outerHTML`, `eval()`, `new Function()`, and external `http(s)://` / `@latest` imports), and `PRODUCT.md`/`DESIGN.md` parity. Landing-page binary claims stay aligned with the latest published release tag (cut a patch/minor tag when new CLI capabilities change published artifacts).
- **Same-PR Documentation Improvement Policy (4-Surface Matrix):** Never defer user-facing documentation to release day. Every PR must evaluate and improve all affected surfaces—recording exact updated files or an explicit `N/A — <reason>` in `## Documentation & Knowledge Impact`:
  1. **Diátaxis User & Security Docs (`docs/`):** update `tutorials/`, `how-to/`, `reference/` (`cli.md`, `rules.md`, `configuration.md`, `releases.md`), `explanation/`, and `security/` (`threat-model.md`, `assurance-case.md` for security hardening) in the same PR.
  2. **Rust Public API Docs (`rustdoc`):** keep `///` / `//!` doc comments and runnable doc-tests current on new or modified public items in `crates/`.
  3. **Navigation, Website & Agentic Docs:** keep `docs/SUMMARY.md`, `docs/README.md`, `README.md`, `site/`, and `integrations/agent-pack/` skills synchronized whenever flags, rules, or MCP tools change.
  4. **Continuous Didactic Improvement ("Leave Docs Better Than You Found Them"):** avoid dense multi-clause parenthetical walls—use scannable bullets, decision tables, explicit callouts for optional/advanced workflows, concrete copy-pasteable CLI or before/after examples, troubleshooting/edge-case notes, and expanded acronyms on first use.

## 4. Mandatory Automated Testing & Coverage Policy

- **New Functionality Policy:** Every contribution adding major new functionality, CLI flags, protocol tools, lockfile parsers, or detection rules **MUST** include automated unit, integration, or paired `safe`/`unsafe` corpus tests in the same Pull Request.
- **Bug-Fix Regression Policy (Red→Green & 4-Layer Matrix):** Every bug fix **MUST** follow a Red→Green workflow—reproduce the defect with a failing test before applying the fix (exceeding the OpenSSF Silver `>= 50%` regression-test threshold)—and evaluate all 4 regression layers defined in [`.agents/skills/mutation-proptest-fuzz/SKILL.md`](./.agents/skills/mutation-proptest-fuzz/SKILL.md):
  1. **Unit / E2E (`cli_smoke.rs`):** Deterministic reproduction isolated from host `~/.gitconfig`, global hooks, and ambient environment state.
  2. **Property-Based (`proptest`):** Structural invariants for parsers, version ranges, UTF-8/UTF-16 indices, JSONC line preservation, and fingerprints.
  3. **Paired `safe`/`unsafe` Corpus (`testdata/corpus/`):** Ground-truth fixtures enforcing `0` false positives when rules exhibit FP/FN defects.
  4. **Fuzzing & Mutation (`fuzz/fuzz_targets/`, `cargo mutants`):** Untrusted input boundary coverage across the corresponding fuzz target and survival checks on critical matching, VEX suppression, and deduplication paths.
- **Statement Coverage Gate (`>= 80%`):** Workspace line/statement coverage measured by `cargo llvm-cov --workspace --exclude xtask --summary-only --fail-under-lines 80` **MUST** remain at or above `80%` in CI.

## 5. Verification Gate (Mandatory Before Every PR)

Run the single deterministic verification gate:

```bash
cargo xtask verify
```

This checks:
1. Multi-agent configuration parity (`cargo xtask sync-agents --check`)
2. SPDX Apache-2.0 headers (`.rs`, `Cargo.toml`, and `.sumex/pipeline.ts`) & `AGENTS.md` byte budgets
3. Fast continuous release-readiness parity (`cargo xtask check-docs`: Cargo/`fuzz` MSRV and workspace dependency version parity, `changelog.d/` fragments + `CHANGELOG.md` `[Unreleased]` syntax, `docs/` navigation & relative links, and `site/` source HTML/CSS & defensive JS hygiene)
4. Formatting (`cargo fmt --all -- --check`)
5. Strict compiler & Clippy lints across workspace crates and fuzz harnesses (`cargo clippy --workspace --all-targets -- -D warnings` & `cargo clippy --manifest-path fuzz/Cargo.toml --bins -- -D warnings`)
6. Unit, integration, corpus precision, and live doc/rule-catalog parity tests (`cargo test --workspace`)
7. Supply-chain & license policy verification (`cargo deny check` when `cargo-deny` is installed)

For user-visible changes between releases, add a fragment under `changelog.d/<issue>.<category>.md` (`added`, `changed`, `deprecated`, `removed`, `fixed`, or `security`) rather than editing [`CHANGELOG.md`](./CHANGELOG.md) directly; maintainers compile fragments via `cargo xtask changelog --version X.Y.Z` when cutting a release.

For full `mdBook` assembly (`cargo xtask build-site`), `< 20 MiB` release binary sizing, and release-tag preparation, run `cargo xtask release-check` (or `cargo xtask release-check --tag vX.Y.Z` on the release-cut branch) following the [Pre-Release Readiness Checklist](./docs/reference/releases.md#4-pre-release-readiness-checklist). To audit OpenSSF Scorecard checks against a clean local repository snapshot (requires Docker), run `cargo xtask scorecard-local`.

## 6. Speculative Sumex CI & Two-Plane Hybrid OIDC Architecture

Uirapia uses a **Two-Plane Hybrid CI/CD Architecture** (detailed in [AI Agents & CI Guide](./docs/how-to/ai-agents-and-ci.md#5-speculative-agentic-cicd-with-sumex-two-plane-hybrid-architecture)):
- **Sumex Execution Plane ([`.sumex/pipeline.ts`](./.sumex/pipeline.ts)):** Runs Wave 1–3 (`pre_pr`), `release` (`cargo xtask release-check`), and `scheduled` (4-wave `cargo mutants` matrix covering all 9 security crates with shared [`.cargo/mutants.toml`](./.cargo/mutants.toml), plus `cargo xtask scorecard-local`) DAG stages deterministically via `sumex run --tui`, `sumex watch`, or Streamable HTTP MCP (`http://127.0.0.1:8080/mcp`). Every step must keep `// SPDX-License-Identifier: Apache-2.0`, explicit `inputs`, minimal `env_allowlist` (`["CARGO_TARGET_DIR"]` on `pre_pr` steps, with release-only `OSXCROSS_ROOT`, `SDKROOT`, `UIRAPIA_RELEASE_TAG`, and `GH_TOKEN` isolated strictly to `stage: "release"`), shell-free `command: [...]` arrays (no `sh -c`), explicit `resources`, and `cache_policy: "disabled"` on `release` / `scheduled` stages.
- **Thin GitHub-Hosted OIDC Attestation Plane ([`.github/workflows/`](./.github/workflows/)):** Preserves SHA-pinned GitHub Actions workflows for OpenSSF Scorecard (`scorecard.yml`), CodeQL (`codeql.yml`), incremental PR `cargo mutants --in-diff` and manual full-crate dispatch (`mutants.yml`), scheduled weekly nightly `cargo-fuzz` smoke campaigns (`fuzz.yml`), automated PR size labels and non-blocking atomic-scope/documentation guardrails (`pr-guardrails.yml`), SLSA + Sigstore Cosign releases (`release.yml`), `crates.io` packaging (`publish-crates.yml`), GitHub Pages deployment (`docs.yml`), and PR/main verification + SARIF upload (`ci.yml`) so all Scorecard checks stay at `10/10`.

## 7. Working with AI Code Agents

- Read [`AGENTS.md`](./AGENTS.md) for global repository constraints.
- Canonical subagents live in [`.agents/subagents/`](./.agents/subagents/) and canonical skills in [`.agents/skills/`](./.agents/skills/).
- Never hand-edit generated files in `.claude/agents/`, `.cursor/`, or `.github/agents/`; edit `.agents/` and run:
  ```bash
  cargo xtask sync-agents
  ```
