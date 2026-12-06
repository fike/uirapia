# ADR 0001: Single-Binary Rust Architecture and Multi-Agent Engineering Harness

<!-- SPDX-License-Identifier: Apache-2.0 -->

- **Status:** Accepted
- **Date:** 2026-12-05
- **License:** Apache-2.0

## Context

Our technical maturity audit of 9 legacy Horusec repositories revealed critical structural bottlenecks:
1. **Docker-in-Docker (DinD) Friction & Fragility:** Copying entire workspaces to `.horusec/` and orchestrating 12+ root-privileged scanner containers broke rootless CI environments, leaked resources, and froze tool versions for years.
2. **Engine Defects:** Regex-only matching (`horusec-engine`) suffered from high false positives, $O(\text{files} \times \text{rules})$ disk reads, unbounded goroutine spawning, and panics on `< 4`-byte files.
3. **Kitchen-Sink Coupling & Operational Sprawl:** A single shared library (`horusec-devkit`) coupled database, AMQP, HTTP, and CLI concerns, while the web stack required 7 microservices, RabbitMQ, 2 PostgreSQL databases, and a custom Kubernetes Operator.
4. **Silent Quality Gates:** Copy-pasted CI checks (`-e=false`), 0% coverage gates, and mock-heavy unit tests masked regressions.

Meanwhile, modern AppSec and software development have shifted toward **AI Code Agents**, **Tree-sitter structural analysis**, **reachable SCA (OSV + EPSS + CISA KEV)**, **SARIF/OpenVEX standards**, and **MCP/LSP native developer workflows**.

## Decision

1. **Single-Binary Zero-Docker Engine in Rust 2024:** Build Uirapia as a modular Cargo workspace compiling into a single static binary (`uirapia`) licensed under **Apache-2.0**, with `#![forbid(unsafe_code)]` and `deny(unwrap_used, expect_used, panic)` enforced by Cargo workspace lints.
2. **Standards-Based Interoperability:** Emit and merge **SARIF 2.1.0**, **CycloneDX**, and **OpenVEX** natively; expose built-in `uirapia lsp` and `uirapia mcp` subcommands instead of maintaining Docker-bound IDE wrappers.
3. **Two-Layer Multi-Agent Architecture (`Write Once, Sync Everywhere`):**
   - Maintain canonical rules (`AGENTS.md`), **9 specialized OSS subagents** (`.agents/subagents/`), and **10 internal engineering skills** (`.agents/skills/`) following the AAIF `agentskills.io` specification.
   - Project tool-specific adapters (`.claude/`, `.cursor/`, `.github/`, `.vscode/`) deterministically via `cargo xtask sync-agents` (validated in CI via `--check`).
   - Ship a distributable **Uirapia AppSec Agent Pack** (`integrations/agent-pack/`) under Apache-2.0 and dogfood it inside Uirapia itself.

## Consequences

- **Positive:** Sub-second incremental scans with zero container runtime; compiler-enforced elimination of panics/data races; seamless contributor experience across Antigravity, Claude Code, Cursor, GitHub Copilot, and Codex; permissive Apache-2.0 governance enforced by `deny.toml`.
- **Trade-offs:** Deep interprocedural taint analysis across complex enterprise languages takes longer to build natively than wrapping legacy third-party containers; mitigated by supporting `uirapia merge *.sarif` to ingest external SARIF producers when needed.
