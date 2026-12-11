# Uirapia Documentation (Diátaxis)

<!-- SPDX-License-Identifier: Apache-2.0 -->

Documentation in Uirapia follows the four **Diátaxis** quadrants so contributors, security engineers, and AI Code Agents always find information in a predictable place:

## 1. Tutorials (`docs/tutorials/`)
- **[Quickstart: First Scan, Live OSV Sync & Baseline Suppression](./tutorials/quickstart.md)** — End-to-end walkthrough from building `uirapia` to triaging findings.

## 2. How-To Guides (`docs/how-to/`)
- **[Integrating with AI Code Agents (`MCP`, `Skills`), Editors (`LSP`), and GitHub Actions](./how-to/ai-agents-and-ci.md)** — Goal-oriented setup recipes for Antigravity, Claude Code, Cursor, GitHub Copilot, VS Code/Neovim, and SARIF CI pipelines.

## 3. Reference (`docs/reference/`)
- **[CLI Subcommands, Flags, Exit Codes & `uirapia.toml`](./reference/cli.md)** — Exact command specification and stream discipline.
- **[Built-in Detection Rules Catalog (52 Rules)](./reference/rules.md)** — Complete table of SAST, Secrets, Reachable SCA, and Cloud/IaC/Container/Agentic rules with `CWE` and severity mappings.
- **[Releases, Pre-Built Binaries & Changelog](./reference/releases.md)** — Published versions, 6-target binary checksums, and release notes history.

## 4. Explanation, Security & ADRs (`docs/explanation/`, `docs/security/`, `docs/adr/`)
- **[Motivation & Single-Pass Engine Architecture](./explanation/motivation-and-architecture.md)** — Why Uirapia was created, lessons from legacy orchestrators, and how AST + SIMD + Reachable SCA work together.
- **[Empirical Benchmarks & Competitor Comparison](./explanation/benchmarks-and-comparison.md)** — Reproducible latency, memory (`RSS`), binary size, and precision benchmarks across 40,409 files of 2025 open-source releases vs. OpenGrep/Semgrep, Trivy, OSV-Scanner, Gitleaks, and Horusec.
- **[Project Roadmap & Maintenance Policy (`2026–2027`)](./explanation/roadmap.md)** — 12-month+ feature milestones, explicit non-goals, supported versions, and upgrade paths.
- **[Security Assurance Case & Requirements](./security/assurance-case.md)** — Security expectations, trust boundaries, secure design principles, and input-validation guarantees.
- **[STRIDE Threat Model & Defensive Controls](./security/threat-model.md)** — Security invariants protecting Uirapia against malicious repositories and prompt injection.
- **Architecture Decision Records (`docs/adr/`):**
  - **[ADR 0001: Single-Binary Rust Architecture and Multi-Agent Engineering Harness](./adr/0001-architecture-and-agentic-workflow.md)**
  - **[ADR 0002: MVP v0.1 Detection Engines, Protocols, and Vetted Dependencies](./adr/0002-mvp-v0-1-engine-and-protocols.md)**
  - **[ADR 0003: Compact Core Binary and Modular Plugin Architecture](./adr/0003-modular-plugins-and-roadmap.md)**
  - **[ADR 0004: Static Website, Zero-Duplication mdBook Portal, and Tech Writer Agent Harness](./adr/0004-static-website-mdbook-and-tech-writer.md)**
  - **[ADR 0005: Zero-Allocation Kubernetes, Helm, and Terraform IaC Auditing](./adr/0005-zero-alloc-k8s-helm-terraform-iac.md)**
  - **[ADR 0006: Native CycloneDX 1.6 SBOM and OpenVEX v0.2.0 Emission](./adr/0006-native-cyclonedx-sbom-and-openvex.md)**
  - **[ADR 0007: Streaming Git History Secret Scanning (`--git-history`)](./adr/0007-streaming-git-history-secret-scanning.md)**
  - **[ADR 0008: Streaming OCI Container Image Inspection (`uirapia image`)](./adr/0008-streaming-oci-container-image-inspection.md)**
  - **[ADR 0009: Zero-Trust Subprocess Plugin Dispatcher (`uirapia plugin`)](./adr/0009-zero-trust-subprocess-plugin-dispatcher.md)**
  - **[ADR 0010: Agentic MCP Triage (`uirapia_triage_vex`) and Advisory Telemetry (`uirapia_advisories_status`)](./adr/0010-agentic-mcp-triage-and-advisory-telemetry.md)**
  - **[ADR 0011: Declarative YAML Custom SAST Rule Packs (`--rules` & `[rules]`)](./adr/0011-declarative-yaml-custom-sast-rules.md)**
  - **[ADR 0012: Live FIRST.org EPSS + CISA KEV Sync Enrichment and pnpm / Yarn Lockfile Parsers](./adr/0012-live-epss-kev-sync-and-pnpm-yarn-lockfiles.md)**
