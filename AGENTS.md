# AGENTS.md — Uirapia Repository Guide for AI Code Agents

<!-- SPDX-License-Identifier: Apache-2.0 -->

Uirapia is a single-binary, zero-Docker Application Security (AppSec) engine in **Rust 2024** under **Apache-2.0**. Keep this root file lean; consult nested `AGENTS.md` files and on-demand skills in `.agents/skills/` for procedural playbooks.

## 1. Essential Commands

- **Full verification gate (run before completing any code/agent task):**
  `cargo xtask verify`
- **Fast docs, MSRV, changelog, and site hygiene check:**
  `cargo xtask check-docs`
- **Pre-release readiness & doc/binary/corpus parity gate:**
  `cargo xtask release-check` (or `cargo xtask release-check --tag vX.Y.Z` when cutting a release)
- **Validate or compile conflict-free `changelog.d/` fragments:**
  `cargo xtask changelog [--check | --version X.Y.Z]`
- **Sync multi-agent adapters after editing `.agents/`, `AGENTS.md`, or `integrations/agent-pack/`:**
  `cargo xtask sync-agents`
- **Build and validate static landing page (`site/`) and `mdBook` portal (`docs/` -> `.site-dist/docs`):**
  `cargo xtask build-site [--browser | --require-browser]` (validates compiled HTML, edit URLs, Mermaid, internal links/anchors, and SVGs; optional headless Chrome/CDP reflow, zero-JS panel, and SVG `<text>` overlap gate)
- **Run local OpenSSF Scorecard snapshot audit (requires Docker):**
  `cargo xtask scorecard-local`
- **Cross-compile/package macOS releases via Sumex `osxcross` (`ADR 0013`):**
  `cargo xtask release-macos`
- **Fast compile & lint check:**
  `cargo clippy --workspace --all-targets -- -D warnings`
- **Run tests:**
  `cargo test --workspace`

## 2. Workspace Architecture & Boundaries

- `crates/uirapia-core`: Shared domain types (`Finding`, `Severity`, `Confidence`, `CweId`, `SourcePosition`), bounded/no-symlink filesystem helpers, parallel repository walker (`ignore` + `rayon`), `uirapia.toml`/baseline loaders (`toml` + `serde_json`), binary inspection, and fingerprints (`sha2`). Zero networking or parser-grammar dependencies.
- `crates/uirapia-sast`: Tree-sitter CST/AST pattern matching, intraprocedural taint tracking, and declarative YAML custom rule packs (`--rules`, `[rules].dirs`, `ADR 0011`).
- `crates/uirapia-secrets`: `AhoCorasick` SIMD prefiltering + bounded `regex` DFA + Shannon entropy + native `.git` history inspection (no `tree-sitter` dependency).
- `crates/uirapia-sca`: 16 lockfile parsers, OSV.dev + EPSS/KEV enrichment, lexical workspace import reachability, and streaming OCI container image inspection (`uirapia image`, `ADR 0008`).
- `crates/uirapia-iac`: Dockerfile, Kubernetes/Helm, Terraform/OpenTofu, OCI image posture, GitHub Actions, Sumex CI pipelines, and AI/MCP configuration auditing.
- `crates/uirapia-sarif`: SARIF 2.1.0, CycloneDX 1.6 SBOM, and OpenVEX v0.2.0 emission/deduplication.
- `crates/uirapia-lsp` & `crates/uirapia-mcp`: Editor LSP server and AI Agent MCP server (9 tools).
- `crates/uirapia-cli`: Single binary entry point (`uirapia`, including zero-trust `SHA-256` plugin dispatcher `uirapia plugin`, `ADR 0009`).
- `xtask`: Deterministic workspace automation (`changelog`, `check-docs`, `sync-agents`, `verify`, `release-check`, `release-macos`, `build-site`, `pr-guardrails`, `scorecard-local`).
- `site/` & `docs/SUMMARY.md`: Zero-dependency static website (`/`) and custom-themed `mdBook` configuration reading `docs/` (`/docs/`).
- `rules/` & `testdata/corpus/`: Apache-2.0 detection rules paired with `safe`/`unsafe` fixtures and ground-truth manifests.
- `integrations/agent-pack/`: Distributable Apache-2.0 AppSec skills for end-user repositories.

## 3. Non-Negotiable Engineering & Security Guardrails

1. **Untrusted Input Assumption:** Every scanned file, lockfile, Git commit, and MCP payload is hostile input.
2. **Compiler-Enforced Safety:** `#![forbid(unsafe_code)]` and `deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)` apply across workspace crates. Never slice untrusted buffers without `.get(...)` bounds checks.
3. **Single-Pass File I/O:** Read and parse each file once per scan ($O(F + R)$), never once per rule ($O(F \times R)$).
4. **No Shell Interpolation:** Never invoke `sh -c` or interpolate paths into shell command strings; pass explicit argument arrays to `std::process::Command`.
5. **Apache-2.0 & Supply Chain Hygiene:** Every `.rs`, `Cargo.toml`, rule, subagent, and `SKILL.md` must declare `Apache-2.0`. Copyleft (`GPL`/`AGPL`/`LGPL`) or source-available (`SSPL`/`Elastic-2.0`/`BSL`) dependencies are forbidden (`deny.toml`).
6. **Single Source of Truth for Agents:** Never manually edit generated files in `CLAUDE.md`, `.claude/`, `.cursor/`, `.vscode/mcp.json`, or `.github/{agents,copilot-instructions.md}`. Edit `.agents/` or `AGENTS.md` and run `cargo xtask sync-agents`.
7. **ADRs Required:** Structural changes, new crates, or heavy dependencies require an ADR in `docs/adr/` first (use skill `write-adr-rfd`).
8. **Issue-First Atomic Governance:** Track every distinct bug, feature, rule, and ADR in its own atomic English GitHub Issue (`GOVERNANCE.md`) paired with one focused PR (`Closes #<id>`, passing the `git revert` test; separate pure refactors from behavior changes). During audits, pre-release reviews, or broad sweeps, **never bundle independent findings into catch-all issues or mega-PRs**—use an umbrella tracking issue (`Refs #<umbrella>`) plus 1 atomic issue and 1 focused PR per root cause. Sign off commits with DCO (`git commit -s`), and record user-visible changes as conflict-free fragments in `changelog.d/<issue>.<category>.md` (compiled into `CHANGELOG.md` at release time via `cargo xtask changelog --version X.Y.Z`).
9. **Continuous Release-Readiness (Always-Releasable `main`):** Never defer documentation, `fuzz/` caller parity, or regression tests to pre-release audits. Every PR must evaluate the **4-Surface Documentation Matrix** (Diátaxis `docs/` & `threat-model.md`, `rustdoc` doc-tests, navigation/`site/`/`agent-pack/`, and leaving touched docs clearer than found—or recording `N/A — <reason>` in `## Documentation & Knowledge Impact`), keep `fuzz/` compiling, and pass `cargo xtask verify` (enforcing `fuzz/` Clippy, `.sumex/pipeline.ts` CAS `inputs` validation, `docs/` link parity, `site/` hygiene, `changelog.d/` checks, and live rule-catalog parity continuously).
