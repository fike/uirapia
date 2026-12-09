# ADR 0002: MVP v0.1 Detection Engines, Protocols, and Vetted Dependencies

<!-- SPDX-License-Identifier: Apache-2.0 -->

- **Status:** Accepted (Updated for full 9-language & OSV sync scope)
- **Date:** 2026-12-06
- **License:** Apache-2.0

## Context

With Uirapia's Apache-2.0 workspace governance and multi-agent engineering harness established (ADR 0001), `v0.1.0` must deliver a production-grade, zero-Docker single binary (`uirapia`) providing structural SAST across 9 major languages, SIMD + entropy secret detection with cross-engine snippet scrubbing, reachable SCA across 12 lockfile formats with opt-in `OSV.dev` batch synchronization, IaC & AI/MCP security auditing, SARIF 2.1.0 output/merging, and stdio `mcp`/`lsp` servers.

## Considered Alternatives

1. **Wrap external scanners via Docker/subprocesses:** Reintroduces container daemon dependencies and multi-second startup overhead. Rejected for core checks; external tools integrate cleanly via `uirapia merge *.sarif`.
2. **Use `tower-lsp` + `tokio` + `reqwest`/`openssl-sys`:** Pulls in heavy async runtimes and C `OpenSSL`/CMake build dependencies. Rejected in favor of synchronous JSON-RPC 2.0 stdio loops and pure-Rust `ureq` + `rustls` (`ring` crypto provider), keeping builds fast, `unsafe`-free in workspace crates, and portable.

## Decision

1. **Vetted Permissive Dependencies (`deny.toml` enforced):**
   - Serialization & Config: `serde`, `serde_json`, `toml`
   - Traversal, Hashing & Parallelism: `ignore`, `rayon`, `sha2`
   - SIMD & AST Engines: `aho-corasick`, `regex`, `tree-sitter` + grammars for `python`, `javascript`, `typescript`, `go`, `rust`, `java`, `php`, `c`, `cpp`, and `ruby`
   - Opt-In HTTPS `OSV.dev` Client: `ureq` (`3.6`) + `rustls` (`0.23`, `ring` provider) + `webpki-roots`
   - Verification (`[dev-dependencies]`): `proptest`, `tempfile`
2. **Offline-by-Default Scan + Opt-In OSV Batch Sync:**
   - `uirapia scan` never performs network I/O; it evaluates built-in advisories plus `.uirapia-advisories.json` (when present) or `--advisory-db <FILE>`.
   - `uirapia advisories sync` queries `https://api.osv.dev/v1/querybatch` and hydrates unique advisories in parallel, enforcing `HTTPS` (allowing `http://127.0.0.1` solely for local mirrors and hermetic tests).
3. **CLI Subcommands (`uirapia-cli`):**
   - `uirapia scan [PATH] [--format text|json|sarif] [--diff <REF>] [--fail-on <SEVERITY>] [--baseline <FILE>] [--advisory-db <FILE>]`
   - `uirapia advisories sync [PATH] [--output <FILE|->] [--api-url <URL>]`
   - `uirapia rules [--format text|json]`
   - `uirapia merge <SARIF...>`
   - `uirapia mcp`
   - `uirapia lsp`
   - `uirapia init [PATH] [--agents]`

## Consequences

- **Positive:** Fast, low-latency scans across 10k+ file repositories, `0` `unsafe` blocks in Uirapia crates, `0` advisories in Uirapia's own `Cargo.lock`, and seamless offline/air-gapped operation with optional live OSV synchronization.
