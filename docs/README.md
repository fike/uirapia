# Uirapia Documentation (Diátaxis)

<!-- SPDX-License-Identifier: Apache-2.0 -->

Documentation in Uirapia follows the four **Diátaxis** quadrants so contributors, AppSec engineers, and AI Code Agents always find information in a predictable place:

## 1. Tutorials (`docs/tutorials/`)
- **[Quickstart: First Scan, Live Advisory Sync & Suppression](./tutorials/quickstart.md)** — Guided 10-minute hands-on walkthrough from installing `uirapia` to reading scan output, syncing `OSV.dev` + `EPSS` + `CISA KEV`, and suppressing a reviewed finding.

## 2. How-To Guides (`docs/how-to/`)
- **[Integrating AI Code Agents (`MCP`, `Skills`), Editors (`LSP`), and CI/CD](./how-to/ai-agents-and-ci.md)** — Setup recipes and enterprise trust boundaries for Antigravity, Claude Code, Cursor, GitHub Copilot, OpenCode, Neovim/VS Code, SHA-pinned GitHub Actions SARIF pipelines, and Uirapia's Two-Plane Hybrid Sumex + GitHub OIDC CI architecture.
- **[SBOM Generation (`CycloneDX 1.6`), `OpenVEX v0.2.0` & SCA Triage](./how-to/sbom-openvex-and-sca-triage.md)** — Live `OSV.dev` / `EPSS` / `CISA KEV` sync, reachability triage ladder, fast vs. `--with-vex` SBOMs, and choosing between `.uirapia-baseline.json` and `OpenVEX v0.2.0`.
- **[Containers (`uirapia image`), Git History Secrets & Cloud IaC](./how-to/containers-git-history-and-iac.md)** — Zero-Docker OCI tarball scanning, streaming `.git` commit history secret sweeps, and Kubernetes/Helm & Terraform/OpenTofu auditing.
- **[Custom YAML SAST Rules & Zero-Trust Subprocess Plugins](./how-to/custom-rules-and-plugins.md)** — Authoring declarative `Tree-sitter` YAML rule packs (`--rules`, `[rules].dirs`) and pinning/running `SHA-256`-verified external plugins (`uirapia plugin`).

## 3. Reference (`docs/reference/`)
- **[CLI Subcommands, Flags, `uirapia.toml` & MCP/LSP Reference](./reference/cli.md)** — Exact command specification, exit codes, environment variables, custom YAML rule schema, and all 9 MCP tool input schemas.
- **[Built-in Detection Rules Catalog (58 Rules)](./reference/rules.md)** — Complete table of SAST (`29`), Secrets (`4`), Reachable SCA (`1`), and Cloud/IaC/Container/Agentic (`24`) rules with `CWE` and severity mappings.
- **[Releases, Pre-Built Binaries & Changelog](./reference/releases.md)** — Published versions, 6-target binary checksums, SLSA Build Provenance & Sigstore Cosign verification, and release notes history.

## 4. Explanation, Security & ADRs (`docs/explanation/`, `docs/security/`, `docs/adr/`)
- **[Modern AppSec Concepts & Glossary in Uirapia](./explanation/appsec-concepts-and-glossary.md)** — Conceptual bridge for traditional AppSec practitioners covering `MCP`, `SKILL.md`, Tool Poisoning & snippet fencing, Workspace Import Reachability + `EPSS` + `CISA KEV`, `CycloneDX`/`OpenVEX`, Zero-Docker OCI, Zero-Trust Plugins, SLSA/Sigstore Rekor v2, and the `v0.4.0` standards glossary.
- **[Motivation & Single-Pass Engine Architecture](./explanation/motivation-and-architecture.md)** — Why Uirapia was created, lessons from legacy orchestrators, and how single-pass SAST, Secrets, Reachable SCA, IaC/OCI streaming, YAML rules, and `SHA-256` plugins fit together.
- **[Empirical Benchmarks & Competitor Comparison](./explanation/benchmarks-and-comparison.md)** — Reproducible latency, memory (`RSS`), binary size, and precision benchmarks across `37,683` files of 8 flagship 2025 open-source releases (plus mega-repo stress tests up to `97,111` files) vs. OpenGrep/Semgrep, Trivy, OSV-Scanner, Gitleaks, and Horusec.
- **[Project Roadmap & Maintenance Policy (`2026–2027`)](./explanation/roadmap.md)** — 12-month+ feature milestones, explicit non-goals, supported versions, and upgrade paths.
- **[Security Assurance Case & Requirements](./security/assurance-case.md)** — Security expectations, trust boundaries, secure design principles, and input-validation guarantees.
- **[STRIDE Threat Model & Defensive Controls](./security/threat-model.md)** — Security invariants protecting Uirapia against malicious repositories, archives, and prompt injection.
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
  - **[ADR 0013: Sumex `osxcross` Cross-Build Worker for macOS Release Binaries](./adr/0013-sumex-osxcross-macos-release-builds.md)**
  - **[ADR 0014: Compact CISA Vulnrichment SSVC Signal Sync and Offline Index](./adr/0014-compact-cisa-vulnrichment-ssvc-index.md)**
  - **[ADR 0015: Deterministic SSVC v2.1 and CISA BOD 26-04 Decision Engine](./adr/0015-deterministic-ssvc-v2-1-and-cisa-bod-26-04-engine.md)**
  - **[ADR 0016: Multi-Source OASIS CSAF 2.0 (`csaf_vex`) Ingestion and Vendor VEX Precedence](./adr/0016-multi-source-oasis-csaf-2-0-vex-ingestion-and-precedence.md)**
  - **[ADR 0017: CycloneDX 1.6 AIBOM Components and OmniBOR (`gitoid:blob:sha256`) Artifact Hashes](./adr/0017-cyclonedx-1-6-aibom-and-omnibor-artifact-hashes.md)**
  - **[ADR 0018: Deterministic Multi-Domain Attack-Chain Correlation](./adr/0018-deterministic-multi-domain-attack-chain-correlation.md)**
