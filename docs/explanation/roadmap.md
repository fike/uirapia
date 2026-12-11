# Project Roadmap & Maintenance Policy (`2026–2027`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

This document defines Uirapia's 12-month+ engineering roadmap, explicit architectural non-goals, and supported-version upgrade path. Active deliverables are tracked transparently in English [GitHub Issues](https://github.com/fike/uirapia/issues) and [Milestones](https://github.com/fike/uirapia/milestones).

## 1. 12-Month+ Engineering Roadmap (`2026 Q4 – 2027 Q4`)

### `v0.2.0` (`2026 Q4` — Release Readiness)
- **Cloud & Container Posture (`ADR 0005`, `ADR 0008`):** Zero-allocation Kubernetes/Helm (`UIRAPIA-K8S-001..005`), Terraform/OpenTofu (`UIRAPIA-TF-001..005`), and streaming OCI/Docker container inspection (`uirapia image`, `UIRAPIA-IMG-001..003`) without Docker.
- **Standards & Agentic Triage (`ADR 0006`, `ADR 0010`):** Native `CycloneDX 1.6` SBOM, bidirectional `OpenVEX v0.2.0` baselines, streaming `.git` commit history secret scanning (`ADR 0007`), zero-trust `SHA-256`-pinned external plugins (`ADR 0009`), `uirapia_triage_vex`, and `uirapia_advisories_status` MCP tools.
- **Extensible SAST & Exploitability Sync (`ADR 0011`, `ADR 0012`):** Declarative YAML custom `Tree-sitter` rules (`--rules`, `[rules].dirs`), live `FIRST.org` EPSS (`epss` + `epss_percentile`) + `CISA KEV` sync, and `pnpm-lock.yaml` / `yarn.lock` lockfile parsers.
- **OpenSSF Best Practices & Scorecard Hardening:** SHA-pinned GitHub Actions + CodeQL, Sigstore Cosign + SLSA release attestations, Private Vulnerability Reporting, formal Assurance Case, and `>= 80%` statement coverage CI enforcement.

### `v0.3.0` (`2027 Q1–Q2` — Prioritization, VEX & AI Supply Chain)
Tracked in [Milestone `v0.3.0`](https://github.com/fike/uirapia/milestone/2):
- **Compact `CISA Vulnrichment` SSVC Signal Index ([#22](https://github.com/fike/uirapia/issues/22)):** Sync compact `exploitation`, `automatable`, and `technical_impact` signals for matched CVEs while keeping `uirapia scan` offline by default.
- **Deterministic `SSVC v2.1` & `CISA BOD 26-04` Engine ([#23](https://github.com/fike/uirapia/issues/23)):** Evaluate `Act` / `Attend` / `Track*` / `Track` priorities against `[context]` settings in `uirapia.toml`.
- **Multi-Source `OASIS CSAF 2.0` (`csaf_vex`) Ingestion ([#24](https://github.com/fike/uirapia/issues/24)):** Deterministic precedence across vendor CSAF advisories and local OpenVEX statements.
- **`CycloneDX 1.6` `AIBOM` & `OmniBOR` Identities ([#25](https://github.com/fike/uirapia/issues/25)):** Emit AI model/agent BOM components alongside `gitoid:blob:sha256` `OmniBOR` artifact identifiers.
- **Deterministic Multi-Domain Attack-Chain Correlation ([#26](https://github.com/fike/uirapia/issues/26)):** Correlate medium/low SAST, Secrets, SCA, and IaC findings into actionable exploit paths.

### `v0.4.0 – v1.0.0` (`2027 Q3–Q4` — Interprocedural Precision, Autofix & 1.0 Stability)
- **Bounded Cross-Function Taint Summaries:** Extend single-pass AST taint resolution across module boundaries while preserving strict RSS caps (`< 350 MB` on mega-repositories).
- **Workspace-Confined SARIF Autofix (`uirapia fix --dry-run`):** Deterministic patch generation strictly confined inside the verified repository root.
- **Bit-for-Bit Reproducible Release Archives & `v1.0.0` Stability:** Deterministic cross-target release builds (`SOURCE_DATE_EPOCH`) and stable CLI / SARIF / MCP / configuration schemas ahead of `v1.0.0`.

## 2. Explicit Non-Goals (What Uirapia Will Not Do)

1. **No Mandatory Docker or Heavy External Runtimes:** Uirapia will never require Docker, Kubernetes, a JVM, Node.js, Python, or an embedded `OPA/Rego` VM to run core scans or container inspection.
2. **No Implicit Network Calls or Telemetry:** `uirapia scan`, `uirapia image`, `uirapia sbom`, `uirapia mcp`, and `uirapia lsp` will never send usage telemetry or make unrequested outbound connections. Live feeds (`OSV.dev`, `FIRST.org EPSS`, `CISA KEV`) remain strictly opt-in via `uirapia advisories sync`.
3. **No Proprietary Rule Gating or Copyleft Dependencies:** All built-in rules, CLI capabilities, and MCP/LSP interfaces remain 100% open source under **Apache-2.0** (`deny.toml` enforced).
4. **No In-Process Arbitrary Native/Wasm Plugins in Core:** Heavy cloud auditors remain isolated as `SHA-256`-verified external subprocesses (`uirapia plugin`) to keep the core binary `< 20 MiB` (`ADR 0003`, `ADR 0009`).

## 3. Maintenance & Upgrade Path Policy

- **Supported Releases:** The latest minor release series (`0.2.x` upon release, transitioning from `0.1.x`) receives active feature updates, advisory definitions, and rapid security fixes (`<= 14–30` day CVD SLA in [`SECURITY.md`](../SECURITY.md)). Critical security vulnerabilities trigger immediate patch releases.
- **Schema Compatibility:** `.uirapia-baseline.json`, `OpenVEX v0.2.0`, `CycloneDX 1.6`, `SARIF 2.1.0`, and `uirapia.toml` preserve backward-compatible field additions (`#[serde(default)]`) across minor versions; any breaking CLI or configuration changes are documented with explicit step-by-step migration notes in [`CHANGELOG.md`](https://github.com/fike/uirapia/blob/main/CHANGELOG.md) and [Releases Reference](../reference/releases.md).
- **In-Place Upgrade & Clean Removal:**
  - Re-run `install.sh --version <vX.Y.Z>` or `cargo install uirapia --locked` to upgrade cleanly in place.
  - Run `install.sh --uninstall` or `cargo uninstall uirapia` to remove the installed binary cleanly.
