# Project Roadmap & Maintenance Policy (`2026–2027`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

This document defines Uirapia's 12-month+ engineering roadmap, explicit architectural non-goals, and supported-version upgrade path. Active deliverables are tracked transparently in English [GitHub Issues](https://github.com/fike/uirapia/issues) and [Milestones](https://github.com/fike/uirapia/milestones).

> **Unfamiliar with `SSVC v2.1`, `CISA BOD 26-04`, `OASIS CSAF 2.0`, `AIBOM`, or `OmniBOR`?** See the plain-English [Roadmap Standards Glossary](./appsec-concepts-and-glossary.md#4-roadmap-standards-glossary-v030).

## 1. 12-Month+ Engineering Roadmap (`2026 Q4 – 2027 Q4`)

### `v0.2.0` (`2026-12-11` — Released Stable)
- **Cloud & Container Posture ([ADR 0005](../adr/0005-zero-alloc-k8s-helm-terraform-iac.md), [ADR 0008](../adr/0008-streaming-oci-container-image-inspection.md)):** Zero-allocation Kubernetes/Helm (`UIRAPIA-K8S-001..005`), Terraform/OpenTofu (`UIRAPIA-TF-001..005`), and streaming OCI/Docker container inspection (`uirapia image`, `UIRAPIA-IMG-001..003`) without Docker.
- **Standards & Agentic Triage ([ADR 0006](../adr/0006-native-cyclonedx-sbom-and-openvex.md), [ADR 0007](../adr/0007-streaming-git-history-secret-scanning.md), [ADR 0009](../adr/0009-zero-trust-subprocess-plugin-dispatcher.md), [ADR 0010](../adr/0010-agentic-mcp-triage-and-advisory-telemetry.md)):** Native `CycloneDX 1.6` SBOM, bidirectional `OpenVEX v0.2.0` baselines, streaming `.git` commit history secret scanning, zero-trust `SHA-256`-pinned external plugins, `uirapia_triage_vex`, and `uirapia_advisories_status` MCP tools.
- **Extensible SAST & Exploitability Sync ([ADR 0011](../adr/0011-declarative-yaml-custom-sast-rules.md), [ADR 0012](../adr/0012-live-epss-kev-sync-and-pnpm-yarn-lockfiles.md)):** Declarative YAML custom `Tree-sitter` rules (`--rules`, `[rules].dirs`), live `FIRST.org` EPSS (`epss` + `epss_percentile`) + `CISA KEV` sync, and `pnpm-lock.yaml` / `yarn.lock` lockfile parsers.
- **OpenSSF Best Practices & Scorecard Hardening:** SHA-pinned GitHub Actions + CodeQL, Sigstore Cosign (with Rekor v2 failover) + SLSA release attestations, Private Vulnerability Reporting, formal Assurance Case, and `>= 80%` statement coverage CI enforcement.

### `v0.3.0` (`2027 Q1–Q2` — Prioritization, VEX, AI Supply Chain & Pipeline Auditing)
Tracked in [Milestone `v0.3.0`](https://github.com/fike/uirapia/milestone/2):
- **Compact `CISA Vulnrichment` SSVC Signal Index ([#22](https://github.com/fike/uirapia/issues/22)):** Sync compact `exploitation`, `automatable`, and `technical_impact` signals from CISA's public CVE enrichment feed while keeping `uirapia scan` offline by default.
- **Deterministic `SSVC v2.1` & `CISA BOD 26-04` Engine ([#23](https://github.com/fike/uirapia/issues/23)):** Evaluate *Stakeholder-Specific Vulnerability Categorization* (`Act` / `Attend` / `Track*` / `Track`) prioritization trees aligned with CISA Binding Operational Directive 26-04 against `[context]` settings in `uirapia.toml`.
- **Multi-Source `OASIS CSAF 2.0` (`csaf_vex`) Ingestion ([#24](https://github.com/fike/uirapia/issues/24)):** Deterministic precedence across vendor *Common Security Advisory Framework* (`CSAF`) advisories and local OpenVEX statements.
- **`CycloneDX 1.6` `AIBOM` & `OmniBOR` Identities ([#25](https://github.com/fike/uirapia/issues/25)):** Emit *AI Bill of Materials* (`machine-learning-model` / agent components) alongside content-addressable `gitoid:blob:sha256` *OmniBOR* artifact dependency identities.
- **Deterministic Multi-Domain Attack-Chain Correlation ([#26](https://github.com/fike/uirapia/issues/26)):** Correlate medium/low SAST, Secrets, SCA, and IaC findings into actionable exploit paths.
- **Hybrid Agent-Native Sumex CI Configuration ([#57](https://github.com/fike/uirapia/issues/57) — Implemented on `main`):** Configured `.sumex/pipeline.ts` (`@sumex/sdk`, Wave 1–3 `pre_pr`, `release`, and `scheduled` stages with AST Early Cutoff, shell-free `command` arrays, minimal `env_allowlist`, bounded `resources`, `cache_policy: "disabled"` on `release`/`scheduled` stages, `cargo xtask verify` SPDX enforcement, and `cargo xtask scorecard-local`) paired with the thin SHA-pinned GitHub OIDC attestation plane (`scorecard.yml`, `codeql.yml`, `release.yml`, `publish-crates.yml`, `docs.yml`, and `ci.yml`) so OpenSSF Scorecard `CI-Tests`, `Packaging`, `SAST`, `Signed-Releases`, `Token-Permissions`, `Dangerous-Workflow`, and `Pinned-Dependencies` remain `10/10` (see [AI Agents & CI Guide](../how-to/ai-agents-and-ci.md#5-speculative-agentic-cicd-with-sumex-two-plane-hybrid-architecture)).
- **Built-in Sumex Pipeline Security Rules (`UIRAPIA-SUMEX-001..004`) ([#58](https://github.com/fike/uirapia/issues/58)):** Audit `.sumex/pipeline.ts` files in `uirapia-iac` for shell bypasses, `env_allowlist` secret leaks, `workdir`/`outputs`/cache escapes, and missing `evalStep` resource/prompt-injection guardrails.

### `v0.4.0 – v1.0.0` (`2027 Q3–Q4` — Interprocedural Precision, Autofix & 1.0 Stability)
- **Bounded Cross-Function Taint Summaries:** Extend single-pass AST taint resolution across module boundaries while preserving strict RSS caps (`< 350 MB` on mega-repositories).
- **Workspace-Confined SARIF Autofix (`uirapia fix --dry-run`):** Deterministic patch generation strictly confined inside the verified repository root.
- **Bit-for-Bit Reproducible Release Archives & `v1.0.0` Stability:** Deterministic cross-target release builds (`SOURCE_DATE_EPOCH`) and stable CLI / SARIF / MCP / configuration schemas ahead of `v1.0.0`.

## 2. Explicit Non-Goals (What Uirapia Will Not Do)

1. **No Mandatory Docker or Heavy External Runtimes:** Uirapia will never require Docker, Kubernetes, a JVM, Node.js, Python, or an embedded `OPA/Rego` VM to run core scans or container inspection.
2. **No Implicit Network Calls or Telemetry:** `uirapia scan`, `uirapia image`, `uirapia sbom`, `uirapia advisories status`, `uirapia plugin list|verify`, `uirapia rules`, `uirapia merge`, `uirapia mcp`, and `uirapia lsp` never send usage telemetry or make unrequested outbound connections. Live feeds (`OSV.dev`, `FIRST.org EPSS`, `CISA KEV`) remain strictly opt-in via `uirapia advisories sync`, and `uirapia plugin run` delegates only to operator-trusted external binaries (which may perform explicit cloud/network probes).
3. **No Proprietary Rule Gating or Copyleft Dependencies:** All built-in rules, CLI capabilities, and MCP/LSP interfaces remain 100% open source under **Apache-2.0** (`deny.toml` enforced).
4. **No In-Process Arbitrary Native/Wasm Plugins in Core:** Heavy cloud auditors remain isolated as `SHA-256`-verified external subprocesses (`uirapia plugin`) to keep the core binary `< 20 MiB` ([ADR 0003](../adr/0003-modular-plugins-and-roadmap.md), [ADR 0009](../adr/0009-zero-trust-subprocess-plugin-dispatcher.md)).

## 3. Maintenance & Upgrade Path Policy

- **Supported Releases:** The latest minor release series (`0.2.x` / `main`) receives active feature updates, advisory definitions, and rapid security fixes (`<= 14–30` day CVD SLA in [`SECURITY.md`](https://github.com/fike/uirapia/blob/main/SECURITY.md)). Critical security vulnerabilities trigger immediate patch releases.
- **Schema Compatibility:** `.uirapia-baseline.json`, `OpenVEX v0.2.0`, `CycloneDX 1.6`, `SARIF 2.1.0`, and `uirapia.toml` preserve backward-compatible field additions (`#[serde(default)]`) across minor versions; any breaking CLI or configuration changes are documented with explicit step-by-step migration notes in [`CHANGELOG.md`](https://github.com/fike/uirapia/blob/main/CHANGELOG.md) and [Releases Reference](../reference/releases.md).
- **In-Place Upgrade & Clean Removal:**
  - Re-run `install.sh --version <vX.Y.Z>` or `cargo install uirapia --locked` to upgrade cleanly in place.
  - Run `install.sh --uninstall` or `cargo uninstall uirapia` to remove the installed binary cleanly.
