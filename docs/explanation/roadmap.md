# Project Roadmap & Maintenance Policy (`2026–2027`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

This document defines Uirapia's 12-month+ engineering roadmap, explicit architectural non-goals, and supported-version upgrade path. Active deliverables are tracked transparently in English [GitHub Issues](https://github.com/fike/uirapia/issues) and [Milestones](https://github.com/fike/uirapia/milestones).

> **Unfamiliar with `SSVC v2.1`, `CISA BOD 26-04`, `OASIS CSAF 2.0`, `AIBOM`, or `OmniBOR`?** See the plain-English [Roadmap Standards Glossary](./appsec-concepts-and-glossary.md#4-roadmap-standards-glossary-v040).

## 1. 12-Month+ Engineering Roadmap (`2026 Q4 – 2027 Q4`)

### `v0.2.0` (`2026-12-11` — Released Stable)
- **Cloud & Container Posture ([ADR 0005](../adr/0005-zero-alloc-k8s-helm-terraform-iac.md), [ADR 0008](../adr/0008-streaming-oci-container-image-inspection.md)):** Zero-allocation Kubernetes/Helm (`UIRAPIA-K8S-001..005`), Terraform/OpenTofu (`UIRAPIA-TF-001..005`), and streaming OCI/Docker container inspection (`uirapia image`, `UIRAPIA-IMG-001..003`) without Docker.
- **Standards & Agentic Triage ([ADR 0006](../adr/0006-native-cyclonedx-sbom-and-openvex.md), [ADR 0007](../adr/0007-streaming-git-history-secret-scanning.md), [ADR 0009](../adr/0009-zero-trust-subprocess-plugin-dispatcher.md), [ADR 0010](../adr/0010-agentic-mcp-triage-and-advisory-telemetry.md)):** Native `CycloneDX 1.6` SBOM, bidirectional `OpenVEX v0.2.0` baselines, streaming `.git` commit history secret scanning, zero-trust `SHA-256`-pinned external plugins, `uirapia_triage_vex`, and `uirapia_advisories_status` MCP tools.
- **Extensible SAST & Exploitability Sync ([ADR 0011](../adr/0011-declarative-yaml-custom-sast-rules.md), [ADR 0012](../adr/0012-live-epss-kev-sync-and-pnpm-yarn-lockfiles.md)):** Declarative YAML custom `Tree-sitter` rules (`--rules`, `[rules].dirs`), live `FIRST.org` EPSS (`epss` + `epss_percentile`) + `CISA KEV` sync, and `pnpm-lock.yaml` / `yarn.lock` lockfile parsers.
- **OpenSSF Best Practices & Scorecard Hardening:** SHA-pinned GitHub Actions + CodeQL, Sigstore Cosign (with Rekor v2 failover) + SLSA release attestations, Private Vulnerability Reporting, formal Assurance Case, and `>= 80%` statement coverage CI enforcement.

### `v0.3.0` (`2026-12-17` — Released Stable)
Tracked in [Milestone `v0.3.0`](https://github.com/fike/uirapia/milestone/2):

- **Bounded `bun.lock` JSONC Parser ([#70](https://github.com/fike/uirapia/issues/70)):**
  - Zero-dependency, `#![forbid(unsafe_code)]` JSONC parser for Bun's text `bun.lock`, wired into `pkg:npm/...` PURLs, `OSV.dev` + `EPSS` + `CISA KEV` sync, workspace JS/TS import reachability, `CycloneDX 1.6`, `OpenVEX v0.2.0`, `uirapia image`, and `fuzz_lockfiles_and_tar`.
- **LSP `didSave`, Custom Rule Caching & Bounded MCP `uirapia_scan` ([#67](https://github.com/fike/uirapia/issues/67), [#141](https://github.com/fike/uirapia/issues/141), [#173](https://github.com/fike/uirapia/issues/173), [#192](https://github.com/fike/uirapia/issues/192)):**
  - Added `textDocument/didSave` in `uirapia-lsp` with stale-diagnostic clearing above `max_file_bytes` and sub-workspace config discovery.
  - Cached resolved `UirapiaConfig` and compiled `CustomRuleSet` across notifications, and added `max_findings`/`offset` severity-first pagination to `uirapia_scan`.
- **Advisory Cache Freshness & `--git-history=auto` ([#76](https://github.com/fike/uirapia/issues/76), [#77](https://github.com/fike/uirapia/issues/77), [#135](https://github.com/fike/uirapia/issues/135), [#137](https://github.com/fike/uirapia/issues/137), [#166](https://github.com/fike/uirapia/issues/166), [#168](https://github.com/fike/uirapia/issues/168), [#199](https://github.com/fike/uirapia/issues/199)–[#201](https://github.com/fike/uirapia/issues/201)):**
  - Non-silent `stderr` notices, bounded `32 MiB` fail-closed cache loading, structured `advisories_status` metadata, and `--require-fresh-advisories` / `[advisories]` CI gating.
  - Shell-free `--git-history=auto` (`[scan] git_history = "auto"`) skipping cleanly inside `.git`-less CAS sandboxes and source tarballs.
- **SCA OSV Range/CVSS Accuracy & Reachability ([#78](https://github.com/fike/uirapia/issues/78), [#79](https://github.com/fike/uirapia/issues/79), [#83](https://github.com/fike/uirapia/issues/83), [#84](https://github.com/fike/uirapia/issues/84), [#87](https://github.com/fike/uirapia/issues/87), [#133](https://github.com/fike/uirapia/issues/133), [#134](https://github.com/fike/uirapia/issues/134), [#136](https://github.com/fike/uirapia/issues/136), [#167](https://github.com/fike/uirapia/issues/167), [#169](https://github.com/fike/uirapia/issues/169), [#194](https://github.com/fike/uirapia/issues/194), [#195](https://github.com/fike/uirapia/issues/195), [#197](https://github.com/fike/uirapia/issues/197)–[#199](https://github.com/fike/uirapia/issues/199), [#228](https://github.com/fike/uirapia/issues/228)):**
  - `OSV` `affected[].package` and multi-branch `introduced`/`fixed`/`last_affected`/`limit` adjacent-boundary sweeps.
  - `CVSS` v3/v4 vector parsing, ecosystem-aware version comparison, prerelease SemVer bounds, `AdvisoryEntry` intervals, anchored JS/TS reachability, and workspace-wide reachability during `--diff`.
- **Structural `uirapia/v2` Fingerprints, Secrets, VEX & Protocol Hardening ([#80](https://github.com/fike/uirapia/issues/80)–[#82](https://github.com/fike/uirapia/issues/82), [#85](https://github.com/fike/uirapia/issues/85), [#86](https://github.com/fike/uirapia/issues/86), [#88](https://github.com/fike/uirapia/issues/88)–[#91](https://github.com/fike/uirapia/issues/91), [#130](https://github.com/fike/uirapia/issues/130)–[#132](https://github.com/fike/uirapia/issues/132), [#138](https://github.com/fike/uirapia/issues/138), [#140](https://github.com/fike/uirapia/issues/140), [#142](https://github.com/fike/uirapia/issues/142), [#165](https://github.com/fike/uirapia/issues/165), [#170](https://github.com/fike/uirapia/issues/170), [#171](https://github.com/fike/uirapia/issues/171), [#174](https://github.com/fike/uirapia/issues/174), [#175](https://github.com/fike/uirapia/issues/175), [#193](https://github.com/fike/uirapia/issues/193), [#196](https://github.com/fike/uirapia/issues/196), [#202](https://github.com/fike/uirapia/issues/202), [#203](https://github.com/fike/uirapia/issues/203)):**
  - Line-shift-resilient `uirapia/v2` structural & salted secret fingerprints, unquoted `.env`/YAML/dotted secrets, and untracked files in `--diff`.
  - JSONC / `opencode.json*` / `claude_desktop_config.json` & escaped-secret redaction in `mcp_audit`, POSIX `--` & exit `0` `--help`, and `[scan].fail_on` in `uirapia image`.
  - Baseline/OpenVEX overrides in `CycloneDX --with-vex`, active `under_investigation`/`in_triage` handling with full PURL matching and last-wins precedence, LSP `[scan].exclude`/SCA parity, SARIF `level: "none"` -> `Severity::Info`, and isolated `driver.rules` in `uirapia merge`.
- **Hybrid Sumex CI, Continuous Release-Readiness & Governance ([#57](https://github.com/fike/uirapia/issues/57), [#68](https://github.com/fike/uirapia/issues/68), [#74](https://github.com/fike/uirapia/issues/74), [#92](https://github.com/fike/uirapia/issues/92), [#94](https://github.com/fike/uirapia/issues/94), [#95](https://github.com/fike/uirapia/issues/95), [#108](https://github.com/fike/uirapia/issues/108), [#143](https://github.com/fike/uirapia/issues/143)–[#146](https://github.com/fike/uirapia/issues/146), [#176](https://github.com/fike/uirapia/issues/176), [#177](https://github.com/fike/uirapia/issues/177), [#204](https://github.com/fike/uirapia/issues/204)–[#209](https://github.com/fike/uirapia/issues/209), [#230](https://github.com/fike/uirapia/issues/230), [#232](https://github.com/fike/uirapia/issues/232)):**
  - Two-Plane Sumex `.sumex/pipeline.ts` (`pre_pr` Waves 1–3 with `docs-parity`, `release`, `scheduled`) paired with thin SHA-pinned GitHub OIDC attestation workflows ([AI Agents & CI Guide](../how-to/ai-agents-and-ci.md#5-speculative-agentic-cicd-with-sumex-two-plane-hybrid-architecture)).
  - Conflict-free `changelog.d/` fragments (`cargo xtask changelog`), continuous `cargo xtask verify` checks (`check-docs`, `fuzz/` Clippy, live rule-catalog parity), 5-target fuzz harnesses, host-isolated Git test helpers, and Always-Releasable `main` + 4-layer regression governance.
- **Built-in Sumex Pipeline Rules (`UIRAPIA-SUMEX-001..004`) ([#58](https://github.com/fike/uirapia/issues/58), [#139](https://github.com/fike/uirapia/issues/139), [#172](https://github.com/fike/uirapia/issues/172)):**
  - Audits `.sumex/pipeline.ts` for shell bypasses, `env_allowlist` secret leaks, `workdir`/`outputs`/cache escapes, and missing `evalStep` resource/prompt-injection guardrails (`52` -> `56` built-in rules).

### `v0.4.0` (`2027 Q1–Q2` — Operational Risk, Multi-Source VEX & AI Supply Chain)
Tracked in [Milestone `v0.4.0`](https://github.com/fike/uirapia/milestone/4):
- **Compact `CISA Vulnrichment` SSVC Signal Index ([#22](https://github.com/fike/uirapia/issues/22)):** Sync compact `exploitation`, `automatable`, and `technical_impact` signals from CISA's public CVE enrichment feed while keeping `uirapia scan` offline by default.
- **Deterministic `SSVC v2.1` & `CISA BOD 26-04` Engine ([#23](https://github.com/fike/uirapia/issues/23)):** Evaluate *Stakeholder-Specific Vulnerability Categorization* (`Act` / `Attend` / `Track*` / `Track`) prioritization trees aligned with CISA Binding Operational Directive 26-04 against `[context]` settings in `uirapia.toml`.
- **Multi-Source `OASIS CSAF 2.0` (`csaf_vex`) Ingestion ([#24](https://github.com/fike/uirapia/issues/24)):** Deterministic precedence across vendor *Common Security Advisory Framework* (`CSAF`) advisories and local OpenVEX statements.
- **`CycloneDX 1.6` `AIBOM` & `OmniBOR` Identities ([#25](https://github.com/fike/uirapia/issues/25)):** Emit *AI Bill of Materials* (`machine-learning-model` / agent components) alongside content-addressable `gitoid:blob:sha256` *OmniBOR* artifact dependency identities.
- **Deterministic Multi-Domain Attack-Chain Correlation ([#26](https://github.com/fike/uirapia/issues/26)):** Correlate medium/low SAST, Secrets, SCA, and IaC findings into actionable exploit paths.

### `v0.5.0 – v1.0.0` (`2027 Q3–Q4` — Interprocedural Precision, Autofix & 1.0 Stability)
- **Bounded Cross-Function Taint Summaries:** Extend single-pass AST taint resolution across module boundaries while preserving strict RSS caps (`< 350 MB` on mega-repositories).
- **Workspace-Confined SARIF Autofix (`uirapia fix --dry-run`):** Deterministic patch generation strictly confined inside the verified repository root.
- **Bit-for-Bit Reproducible Release Archives & `v1.0.0` Stability:** Deterministic cross-target release builds (`SOURCE_DATE_EPOCH`) and stable CLI / SARIF / MCP / configuration schemas ahead of `v1.0.0`.

## 2. Explicit Non-Goals (What Uirapia Will Not Do)

1. **No Mandatory Docker or Heavy External Runtimes:** Uirapia will never require Docker, Kubernetes, a JVM, Node.js, Python, or an embedded `OPA/Rego` VM to run core scans or container inspection.
2. **No Implicit Network Calls or Telemetry:** `uirapia scan`, `uirapia image`, `uirapia sbom`, `uirapia advisories status`, `uirapia plugin list|verify`, `uirapia rules`, `uirapia merge`, `uirapia mcp`, and `uirapia lsp` never send usage telemetry or make unrequested outbound connections. Live feeds (`OSV.dev`, `FIRST.org EPSS`, `CISA KEV`) remain strictly opt-in via `uirapia advisories sync`, and `uirapia plugin run` delegates only to operator-trusted external binaries (which may perform explicit cloud/network probes).
3. **No Proprietary Rule Gating or Copyleft Dependencies:** All built-in rules, CLI capabilities, and MCP/LSP interfaces remain 100% open source under **Apache-2.0** (`deny.toml` enforced).
4. **No In-Process Arbitrary Native/Wasm Plugins in Core:** Heavy cloud auditors remain isolated as `SHA-256`-verified external subprocesses (`uirapia plugin`) to keep the core binary `< 20 MiB` ([ADR 0003](../adr/0003-modular-plugins-and-roadmap.md), [ADR 0009](../adr/0009-zero-trust-subprocess-plugin-dispatcher.md)).

## 3. Maintenance & Upgrade Path Policy

- **Supported Releases:** The latest minor release series (`0.3.x` / `main`) receives active feature updates, advisory definitions, and rapid security fixes (`<= 14–30` day CVD SLA in [`SECURITY.md`](https://github.com/fike/uirapia/blob/main/SECURITY.md)). Critical security vulnerabilities trigger immediate patch releases.
- **Schema Compatibility:** `.uirapia-baseline.json`, `OpenVEX v0.2.0`, `CycloneDX 1.6`, `SARIF 2.1.0`, and `uirapia.toml` preserve backward-compatible field additions (`#[serde(default)]`) across minor versions; any breaking CLI or configuration changes are documented with explicit step-by-step migration notes in [`CHANGELOG.md`](https://github.com/fike/uirapia/blob/main/CHANGELOG.md) and [Releases Reference](../reference/releases.md).
- **In-Place Upgrade & Clean Removal:**
  - Re-run `install.sh --version <vX.Y.Z>` or `cargo install uirapia --locked` to upgrade cleanly in place.
  - Run `install.sh --uninstall` or `cargo uninstall uirapia` to remove the installed binary cleanly.
