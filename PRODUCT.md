# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Stack

Static HTML/CSS/JS landing page at root (`site/`) + zero-duplication custom-themed `mdBook` at `/docs/` (`site/mdbook/book.toml` reading `docs/`), assembled via `cargo xtask build-site` and deployed to GitHub Pages (`gh-pages` branch).

## Users

1. **Open-source & application developers** running pre-commit or PR checks locally without Docker daemons or multi-hundred-megabyte vulnerability DB downloads.
2. **AppSec & DevSecOps engineers** triaging SAST, Secrets, Reachable SCA, and CI/CD findings in SARIF 2.1.0 and OpenVEX baselines.
3. **AI Code Agent builders & users** operating Antigravity / Gemini CLI, Claude Code, Cursor, GitHub Copilot, OpenAI Codex, or OpenCode who need fast synchronous security hooks, confined `uirapia mcp` stdio tools, and `MCP` / `SKILL.md` / `AGENTS.md` poisoning protection.

## Product Purpose

Deliver a single-binary, zero-Docker Application Security (AppSec) engine in Rust 2024 (`Apache-2.0`) that scans source repositories in a single parallel pass—combining Tree-sitter SAST, SIMD + Shannon-entropy Secrets, import-reachable SCA (`OSV.dev` / `EPSS` / `KEV`), and IaC / Agentic configuration auditing—and present both an immediate overview on the root landing page (`/`) and searchable Diátaxis documentation (`/docs/`).

## Positioning

- **Fast Single-Pass `O(F + R)` Engine:** Reads and decodes each file once per scan, dispatching in-memory buffers across four engines simultaneously—achieving `0.98 s` offline across `37,697` files (`8` flagship 2025 repos, `v0.4.0`), `9.0x–137.3x` faster than Trivy, Gitleaks, TruffleHog, OSV-Scanner, and OpenGrep (`2,021` YAML rules).
- **Compiler-Enforced Memory Safety:** `#![forbid(unsafe_code)]`, `deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)`, `< 20 MiB` static binary (`17.5 MiB` in `v0.1.0`, `19.2 MiB` in `v0.2.0`, `19.67 MiB` in `v0.3.0`, `17.73 MiB` in `v0.4.0`), and zero Docker containers.
- **80.0% SCA Noise Reduction & Operational Risk:** Separates `reachable: true` vs. `reachable: false` dependency advisories via workspace import analysis across `9` ecosystems (`1,834` → `366` reachable on the 5 flagship lockfile repos), enriches with `CISA Vulnrichment` SSVC signals, evaluates deterministic `SSVC v2.1` + `CISA BOD 26-04` SLAs, ingests multi-source `OASIS CSAF 2.0` VEX, emits `CycloneDX 1.6` **AIBOM** + `OmniBOR` (`gitoid:blob:sha256`) hashes, and correlates deterministic attack chains (`UIRAPIA-CHAIN-001..005`).
- **Native Agentic Attack-Surface Defense:** Detects unpinned/shell `mcp.json` servers (`UIRAPIA-MCP-001`), hardcoded MCP `env` credentials (`UIRAPIA-MCP-002`), and indirect prompt injection / covert exfiltration / Trojan-Source BiDi overrides in `SKILL.md` / `AGENTS.md` (`UIRAPIA-MCP-003`).

## Operating Context

- **CLI & CI/CD:** `uirapia scan .`, `uirapia scan . --rules ./custom-rules`, `uirapia scan . --git-history`, `uirapia scan . --fail-on-ssvc act`, `uirapia scan . --vex vendor-csaf/`, `--ignore-vendor-vex`, `--no-chains`, `uirapia image <ARCHIVE>`, `uirapia plugin run <NAME>`, `uirapia sbom . --with-vex`, `--no-aibom`, `--include-plugins`, `--diff origin/main`, `--fail-on`, `--format sarif|json|cyclonedx|openvex`, `uirapia advisories sync .`, `uirapia advisories status .`, `uirapia merge`, `uirapia init --agents`.
- **Protocols:** Built-in `uirapia mcp` (`uirapia_scan`, `uirapia_image_scan`, `uirapia_sbom`, `uirapia_advisories_status`, `uirapia_triage_vex`, `uirapia_list_plugins`, `uirapia_run_plugin`, `uirapia_explain_rule`, `uirapia_list_rules`), `uirapia lsp` (UTF-16 IDE diagnostics with SSVC v2.1 & single-file chains), OASIS SARIF 2.1.0, `OASIS CSAF 2.0` (`csaf_vex`) VEX ingestion, native `CycloneDX 1.6` SBOM/**AIBOM** + `OmniBOR` (`gitoid:blob:sha256`), bidirectional `OpenVEX v0.2.0` (`--baseline`), and `uirapia-plugin/v1`.
- **Documentation & Repository Truth:** `README.md`, Diátaxis `docs/` (`tutorials/`, `how-to/`, `reference/`, `explanation/`, `security/`, `adr/`), `install.sh`, and `Cargo.toml`.

## Capabilities and Constraints

- **58 built-in rules (`29` SAST — `56` in `v0.3.0`, `52` in `v0.2.0`, `39` in `v0.1.0`) + `5` deterministic attack-chain patterns (`UIRAPIA-CHAIN-001..005`):** 29 SAST rules across Python, JS/TS/TSX, Go, Rust, Java, PHP, C/C++, and Ruby/Rails + declarative YAML custom rule packs (`--rules`); 4 Secrets rules (`SEC-001..004`, working tree + streaming `--git-history[=auto]` + OCI layers); 1 Reachable SCA rule (`SCA-001` across 16 lockfile/manifest formats incl. `bun.lock` + `apk`/`dpkg`/container metadata); 24 IaC/Cloud/Container/CI/MCP rules (`K8S-001..005`, `TF-001..005`, `IMG-001..003`, `MCP-001..003`, `GHA-001..002`, `DOCKER-001..002`, `SUMEX-001..004`).
- **Offline by default:** `uirapia scan` makes zero network calls; `uirapia advisories sync` explicitly queries `OSV.dev`, `FIRST.org` EPSS (`epss` + `epss_percentile`), `CISA KEV`, and `CISA Vulnrichment` SSVC over `rustls`.
- **Language:** English (`en`) across the site and documentation, matching the OSS repository.
- **Security & License Constraints:** Strict `Apache-2.0` SPDX headers; zero `.innerHTML`/`.outerHTML`/`eval`/`new Function` in client JS; zero unpinned GitHub Actions or shell interpolation in workflows.

## Brand Commitments

- **Name & Etymology:** **Uirapia** (`/ˌwɪr.əˈpiː.ə/`, "wee-ruh-PEE-uh") — portmanteau of **Uirapuru** (the Amazonian songbird whose clear call cuts through rainforest noise: high signal, zero noise) and **Harpia** (the Harpy Eagle, *Harpia harpyja*: surgical canopy vision).
- **License:** Open-source under `Apache-2.0` (`https://github.com/fike/uirapia`).

## Evidence on Hand

- `README.md` — Concise product overview, 4-domain coverage summary, quickstart (`install.sh`, `cargo install uirapia --locked`), and Diátaxis documentation links.
- `docs/explanation/benchmarks-and-comparison.md` — Empirical `v0.4.0` 3-run median `/usr/bin/time -v` benchmarks reproduced via `scripts/bench/run_benchmarks.py` (`AMD Ryzen AI Max+ 395`, 8 flagship 2025 repos, `37,697` files in `0.98 s` offline / `0.99 s` `+OSV`, `158.9 MiB` peak RSS; 4 modern workloads; 6 mega-repo snapshots; OCI incl. RFC 8878 skippable `zstd`; `v0.4.0` `testdata/corpus` `28/28` unsafe files / `121/121` exact TP, `0/29` FP in `8.2 ms` / `15.6 MiB` RSS; `80.0%` SCA noise reduction on the 5 flagship lockfile repos).
- `docs/reference/rules.md` — Full 58-rule catalog (`39` in `v0.1.0`, `10` IaC rules in `ADR 0005`, `3` OCI image rules in `ADR 0008`, `4` Sumex pipeline rules in `v0.3.0`, `+2` SAST rules in `v0.4.0`) plus `UIRAPIA-CHAIN-001..005` attack-chain patterns.
- `docs/explanation/appsec-concepts-and-glossary.md`, `docs/reference/cli.md`, `docs/tutorials/quickstart.md`, `docs/how-to/{ai-agents-and-ci,sbom-openvex-and-sca-triage,containers-git-history-and-iac,custom-rules-and-plugins}.md`, `docs/security/{assurance-case,threat-model}.md`.
- **Explicit Absences (Do Not Fabricate):** No commercial pricing tiers, no enterprise customer logos, no user testimonials, and no hosted SaaS endpoints exist.

## Product Principles

1. **Prove with empirical measurements, never vague claims:** Every performance and precision number on the site must trace directly to `docs/explanation/benchmarks-and-comparison.md` or `docs/reference/rules.md`.
2. **Show the mechanism immediately:** Visitors should see real commands, outputs, and single-pass multi-engine telemetry in the first viewport.
3. **Zero duplication across surfaces:** The root landing page persuades and routes; `mdBook` renders canonical `docs/` at `/docs/` without copying prose.
4. **Respect user & platform defaults:** Honor `prefers-color-scheme` and `prefers-reduced-motion`, keep interactive controls accessible via keyboard and screen readers, and zero-dependency client scripts safe against Uirapia's own SAST checks.
