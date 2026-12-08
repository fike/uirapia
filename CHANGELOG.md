# Changelog

<!-- SPDX-License-Identifier: Apache-2.0 -->

All notable changes to **Uirapia** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **POSIX Shell Installer (`install.sh`):** Added `install.sh` with `SHA256SUMS.txt` verification for Linux and macOS (`x86_64` and `ARM64`), including pinned version and custom install directory options (`#1`).
- **GitHub Pages Website & `mdBook` Portal:** Added the zero-dependency static landing page (`site/`), custom-themed zero-duplication `mdBook` documentation portal (`docs/` -> `/docs/`), `cargo xtask build-site`, and automated `gh-pages` deployment workflow (ADR 0004) (`#2`, `#3`).
- **Tech Writer Agent Harness:** Added `.agents/subagents/tech-writer.md` and `.agents/skills/tech-writer-docs/SKILL.md` synchronized via `cargo xtask sync-agents` (`#2`).
- **OpenCode v2.0 Integration Guide:** Documented OpenCode v2.0 MCP configuration, Code Mode permissions, and verification workflow in `docs/how-to/ai-agents-and-ci.md`.

### Changed
- **Release & Publish Workflows:** Prepared workspace crate manifests for `crates.io` publication with idempotent HTTP 429 retry-after backoff.
- **Website Metadata:** Updated repository homepage and `Cargo.toml` package URLs to `https://fike.github.io/uirapia/` and `https://fike.github.io/uirapia/docs/`, and refined hero copy to highlight speed, low memory footprint, agentic security, and MCP (`#3`).

### Security
- **Patched `serde_json` Advisories:** Upgraded `serde_json` to `>= 1.0.157` in `Cargo.toml` and `Cargo.lock` to resolve `RUSTSEC-2026-0649`, `RUSTSEC-2026-0650`, and `RUSTSEC-2026-0659` (`#2`).

## [0.1.0] - 2026-12-06

### Added
- **Initial Public Release (Rust 2024, Apache-2.0, `#![forbid(unsafe_code)]`):** Single-binary, zero-Docker Application Security engine engineered for sub-second developer feedback and AI Code Agents.
- **Single-Pass Core (`uirapia-core`):** Parallel workspace walker (`ignore` + `rayon`), UTF-8/UTF-16 `LineIndex`, ANSI/BiDi Trojan-Source snippet sanitization, and OpenVEX-style `.uirapia-baseline.json` fingerprint suppression.
- **Structural Tree-sitter SAST (`uirapia-sast` — 27 rules):** AST pattern matching and intraprocedural taint checks across Python, JavaScript/TypeScript/TSX, Go, Rust, Java, PHP, C/C++, and Ruby/Rails.
- **Contextual Secrets (`uirapia-secrets` — 4 rules):** `Aho-Corasick` SIMD prefiltering, Shannon entropy scoring, and cross-engine snippet secret scrubbing.
- **Source-Reachable SCA (`uirapia-sca` — 12 lockfile/manifest formats):** Offline default scanning with `uirapia advisories sync` batch `OSV.dev` querying over `rustls` (`EPSS` and `CISA KEV` enrichment) and workspace import reachability (`-72.5%` transitive alert noise reduction across benchmarked repos).
- **IaC, CI/CD & Agentic Security (`uirapia-iac` — 7 rules):** Audits `mcp.json` unpinned execution and hardcoded `env` secrets, `SKILL.md`/`AGENTS.md` prompt injection and BiDi overrides, GitHub Actions workflows, and multi-stage `Dockerfile` configurations.
- **Native Standards & Agent Protocols:** OASIS SARIF 2.1.0 output and fingerprint-deduplicating `uirapia merge` (`uirapia-sarif`), confined `uirapia mcp` JSON-RPC 2.0 stdio server (`2024-11-05`), UTF-16 `uirapia lsp` editor diagnostics server, and `uirapia init --agents` installing 4 distributable Apache-2.0 AppSec skills.
- **Multi-Platform Release Matrix:** Pre-built release archives with `SHA256SUMS.txt` across 6 targets (`x86_64` and `ARM64` for Linux, macOS, and Windows) alongside `crates.io` publication.

[Unreleased]: https://github.com/fike/uirapia/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/fike/uirapia/releases/tag/v0.1.0
