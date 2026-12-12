# Changelog

<!-- SPDX-License-Identifier: Apache-2.0 -->

All notable changes to **Uirapia** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **AppSec Conceptual Bridge & Expanded Diátaxis Documentation:** Added [`docs/explanation/appsec-concepts-and-glossary.md`](./docs/explanation/appsec-concepts-and-glossary.md) bridging traditional AppSec engineers to `MCP`, `SKILL.md`/Tool Poisoning/`<untrusted_code_snippet>` fencing, Workspace Import Reachability + `EPSS` + `CISA KEV`, `CycloneDX 1.6` vs. `OpenVEX v0.2.0` vs. `.uirapia-baseline.json`, zero-Docker OCI inspection, `SHA-256` subprocess plugins, SLSA/Sigstore Rekor v2, and the `v0.3.0` standards glossary; split `docs/how-to/` into 4 task-oriented guides (`ai-agents-and-ci.md`, `sbom-openvex-and-sca-triage.md`, `containers-git-history-and-iac.md`, `custom-rules-and-plugins.md`), refocused `docs/tutorials/quickstart.md` with annotated output and valid 64-hex fingerprints, and slimmed `README.md` into a concise landing page (`#59`).

### Changed
- **Documentation Factual Parity & Hardened `release-check`:** Fixed `gh attestation verify` release archive targets and Rekor v2 (`--use-signed-timestamps`) guidance, removed phantom `UIRAPIA-PY-004`/`UIRAPIA-RS-002` catalog rows and corrected `PY-001`/`JAVA-003` claims, documented all 9 MCP tool schemas and missing `sbom`/`plugin`/`UIRAPIA_PLUGIN_DIR`/YAML `references` options in `docs/reference/cli.md`, synchronized `SECURITY.md`, `threat-model.md`, `assurance-case.md`, `roadmap.md`/`ROADMAP.md` (`#57`, `#58`), and `site/index.html`, and hardened `cargo xtask release-check` to enforce bidirectional rule-ID equality and cross-doc relative link validation (`#59`).

### Fixed
- **Sigstore Rekor v2 Release Signing Failover:** Hardened `.github/workflows/release.yml` to publish SLSA-attested release archives prior to bundle upload and automatically fail over `cosign sign-blob` to Sigstore's production Rekor v2 transparency log (`log2025-1.rekor.sigstore.dev`) and Timestamp Authority when Rekor v1 (`rekor.sigstore.dev`) returns upstream HTTP 500 errors (`#55`).

## [0.2.0] - 2026-12-11

### Added
- **Automated Pre-Release Readiness Gate & Synchronized Pre-`v0.2.0` Documentation:** Added `cargo xtask release-check [--tag vX.Y.Z]` (`xtask/src/release_check.rs`) enforcing `Cargo.toml` MSRV parity with `README.md` and `fuzz/Cargo.toml`, `docs/README.md` <-> `docs/SUMMARY.md` navigation parity, `< 20 MiB` release binary budget, live `uirapia rules --format json` parity against `docs/reference/rules.md` and `site/index.html`, self-scan (`--fail-on high`), `testdata/corpus` `0` false positives, `mdBook`/site build + defensive JS audit, `fuzz/` Clippy/MSRV + bounded `cargo +nightly fuzz` smoke runs, SemVer progression + `cargo semver-checks` compatibility checks, and `cargo xtask verify`; synchronized pre-`v0.2.0` documentation across `README.md`, `docs/`, `site/index.html`, and `PRODUCT.md`, and codified the 4-phase Pre-Release Readiness Checklist in [`docs/reference/releases.md`](./docs/reference/releases.md) (`#51`).
- **OpenSSF Best Practices Passing & Silver Readiness:** Added 12-month+ roadmap ([`ROADMAP.md`](./ROADMAP.md) & [`docs/explanation/roadmap.md`](./docs/explanation/roadmap.md)), formal Security Assurance Case ([`docs/security/assurance-case.md`](./docs/security/assurance-case.md)), explicit coding/testing/regression policies in [`CONTRIBUTING.md`](./CONTRIBUTING.md), CVE response workflow & researcher credit policy in [`SECURITY.md`](./SECURITY.md), `< 7`-day access continuity safeguards in [`GOVERNANCE.md`](./GOVERNANCE.md), POSIX `PREFIX`/`DESTDIR` + `--uninstall` support in [`install.sh`](./install.sh), Cosign/SLSA signature verification instructions, and a `>= 80%` `cargo-llvm-cov` statement coverage CI gate in [`.github/workflows/ci.yml`](./.github/workflows/ci.yml) (`#49`, `Refs #21`).
- **Live `FIRST.org` EPSS + `CISA KEV` Enrichment & `pnpm` / `Yarn` Lockfile Parsers (`ADR 0012`):** Extended `uirapia advisories sync` over `rustls` with opt-in `FIRST.org` EPSS (`epss` + `epss_percentile`) batch lookups and `CISA KEV` catalog tagging (`--epss-url`, `--kev-url`, `--no-enrich`), propagated `epss_percentile` through `Finding`, `SbomVulnerability`, SARIF 2.1.0 `properties`, and CycloneDX 1.6 vulnerability attributes, and added bounded `pnpm-lock.yaml` (`v5.4`–`v9`) and `yarn.lock` (`Classic v1` & `Berry v2`–`v4`) parsers with workspace import reachability and `pkg:npm/...` PURLs (`#19`).
- **Declarative YAML Custom SAST Rule Packs (`ADR 0011`):** Added zero-dependency declarative `.yaml`/`.yml` custom `Tree-sitter` S-expression rule packs (`--rules <PATH>` and workspace-confined `[rules].dirs` in `uirapia.toml`) sharing Uirapia's single-pass `O(F + R)` CST across all 11 SAST grammars, exposed in `uirapia rules`, SARIF 2.1.0 `driver.rules`, `uirapia mcp` (`rules_dir`), and `uirapia lsp` (`#18`).
- **OpenSSF Scorecard Automation & Isolated Fuzz Harness:** Added `site/.well-known/security.txt` (`RFC 9116`), `.github/dependabot.yml` (`cargo` + `fuzz` + `github-actions`), `.github/workflows/scorecard.yml` (public Scorecard publishing + SARIF Code Scanning upload), and an isolated `fuzz/` (`cargo-fuzz` / `libfuzzer_sys`) harness covering text/path decoding, SARIF/OpenVEX/CycloneDX JSON, lockfiles/streaming tar archives, and IaC/OCI configs (`#21`).
- **Agentic MCP Triage & Advisory Telemetry (`ADR 0010`):** Added bounded `uirapia_triage_vex` (persisting baseline and OpenVEX v0.2.0 triage statements), `uirapia advisories status` CLI command, and `uirapia_advisories_status` MCP tool (`#16`).
- **OSS Governance & Issue-First Templates:** Added [`GOVERNANCE.md`](./GOVERNANCE.md), structured GitHub Issue Forms (`.github/ISSUE_TEMPLATE/`), `.github/PULL_REQUEST_TEMPLATE.md`, `CONTRIBUTING.md` & `AGENTS.md` issue-first workflow guardrails, and milestone `v0.2.0` tracking (`#17`).
- **Zero-Trust Subprocess Plugin Dispatcher (`ADR 0009`):** Added `uirapia plugin list|trust|verify|remove|run` plus confined `uirapia_list_plugins` and `uirapia_run_plugin` MCP tools with mandatory pre-spawn `SHA-256` pinning (`plugins.toml`), symlink rejection, bounded `stdio`, timeout reaping, and `SARIF 2.1.0` / `Finding` ingestion (`#14`).
- **Streaming OCI / Docker Container Image Inspection (`ADR 0008`):** Added zero-Docker, zero-disk-extraction `uirapia image <ARCHIVE>`, `uirapia sbom --image`, `uirapia advisories sync --image`, and `uirapia_image_scan` MCP tool covering `apk`/`dpkg` OS packages, container app lockfiles with `.wh.` whiteout folding, multi-layer secrets, and `UIRAPIA-IMG-001..003` (`49` -> `52` rules) (`#13`).
- **Streaming Git History Secret Scanning (`ADR 0007`):** Added bounded streaming `.git` commit history secret scanning (`--git-history`, `--max-commits <N>`, `max_history_commits`, and `uirapia_scan` MCP parameters) using hardened `git log -p -U0` streams (`#12`).
- **Native CycloneDX 1.6 SBOM & OpenVEX v0.2.0 (`ADR 0006`):** Added `uirapia sbom`, `uirapia scan --format cyclonedx|openvex`, bidirectional OpenVEX `--baseline`, `O(L)` lockfile-only BOM fast path, and `uirapia_sbom` MCP tool (`#11`).
- **Zero-Allocation Kubernetes, Helm & Terraform IaC Auditing (`ADR 0005`):** Added 10 built-in rules (`UIRAPIA-K8S-001..005` and `UIRAPIA-TF-001..005`) powered by SIMD prefilters and bounded-stack state machines (`39` -> `49` rules) (`#10`).
- **POSIX Shell Installer (`install.sh`):** Added `install.sh` with `SHA256SUMS.txt` verification for Linux and macOS (`x86_64` and `ARM64`), including pinned version and custom install directory options (`#1`).
- **GitHub Pages Website & `mdBook` Portal:** Added the zero-dependency static landing page (`site/`), custom-themed zero-duplication `mdBook` documentation portal (`docs/` -> `/docs/`), `cargo xtask build-site`, and automated `gh-pages` deployment workflow (ADR 0004) (`#2`, `#3`).
- **Tech Writer Agent Harness:** Added `.agents/subagents/tech-writer.md` and `.agents/skills/tech-writer-docs/SKILL.md` synchronized via `cargo xtask sync-agents` (`#2`).
- **OpenCode v2.0 Integration Guide:** Documented OpenCode v2.0 MCP configuration, Code Mode permissions, and verification workflow in `docs/how-to/ai-agents-and-ci.md`.

### Changed
- **Dependency & Workflow Supply-Chain Rollup:** Upgraded workspace `sha2` (`0.11`), `toml` (`1.2`), `tree-sitter` (`0.27`), and Tree-sitter grammar crates (`c`, `go`, `javascript`, `php`, `python`, `rust`) with workspace/fuzz `rust-version = "1.90"`, upgraded SHA-pinned GitHub Actions (`actions/checkout v7.0.1`, `actions/upload-artifact v7.0.2`, `actions/download-artifact v8.0.2`, `github/codeql-action/upload-sarif v4.39.5`), and grouped weekly Dependabot PRs per ecosystem (scoping `/fuzz` to `libfuzzer-sys`) in `.github/dependabot.yml` (`Refs #21`).
- **Phase 2 Streaming Memory & Latency Architecture:** Added lockfile-first SCA watch plans (`ActiveEcosystems`), exhaustive SAST `Aho-Corasick` prefilters, bounded `LargeAstLimiter` concurrency, and bounded secret DFA size (`Linux Kernel` `-84.6%` Max RSS / `-75.0%` wall time) (`#9`).
- **Release & Publish Workflows:** Prepared workspace crate manifests for `crates.io` publication with idempotent HTTP 429 retry-after backoff.
- **Website Metadata:** Updated repository homepage and `Cargo.toml` package URLs to `https://fike.github.io/uirapia/` and `https://fike.github.io/uirapia/docs/`, and refined hero copy to highlight speed, low memory footprint, agentic security, and MCP (`#3`).

### Security
- **OpenSSF Scorecard Supply-Chain & Release Hardening:** Added SHA-pinned CodeQL analysis (`.github/workflows/codeql.yml`) over `actions`, `javascript-typescript`, and `rust`, pinned all GitHub Actions across every workflow to full 40-character commit SHAs, added explicit HTTPS Coordinated Vulnerability Disclosure links in `SECURITY.md`, uploaded dogfooded `uirapia scan . --format sarif` results to GitHub Code Scanning in CI, and added GitHub SLSA Build Provenance attestations (`actions/attest-build-provenance`) plus keyless Sigstore Cosign signatures (`SHA256SUMS.txt.sigstore.json`) to release artifacts (`#21`).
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

[Unreleased]: https://github.com/fike/uirapia/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/fike/uirapia/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/fike/uirapia/releases/tag/v0.1.0
