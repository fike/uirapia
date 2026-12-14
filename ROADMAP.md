# Uirapia Project Roadmap (`ROADMAP.md`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

Uirapia publishes a transparent **12-month+ roadmap** alongside explicit non-goals and upgrade policies. All upcoming features and architecture proposals are tracked in English [GitHub Issues](https://github.com/fike/uirapia/issues) and [Milestones](https://github.com/fike/uirapia/milestones).

For the full engineering specification and standards glossary, see [`docs/explanation/roadmap.md`](./docs/explanation/roadmap.md) and [`docs/explanation/appsec-concepts-and-glossary.md`](./docs/explanation/appsec-concepts-and-glossary.md).

## Timeline Overview (`2026 Q4 – 2027 Q4`)

| Target | Focus Areas | Tracking |
| :--- | :--- | :--- |
| **`v0.2.0` (`2026-12-11` — Released)** | K8s/Helm & Terraform IaC ([ADR 0005](./docs/adr/0005-zero-alloc-k8s-helm-terraform-iac.md)), `CycloneDX 1.6` & `OpenVEX v0.2.0` ([ADR 0006](./docs/adr/0006-native-cyclonedx-sbom-and-openvex.md)), streaming `--git-history` ([ADR 0007](./docs/adr/0007-streaming-git-history-secret-scanning.md)), zero-Docker `uirapia image` ([ADR 0008](./docs/adr/0008-streaming-oci-container-image-inspection.md)), SHA-256 subprocess plugins ([ADR 0009](./docs/adr/0009-zero-trust-subprocess-plugin-dispatcher.md)), MCP triage ([ADR 0010](./docs/adr/0010-agentic-mcp-triage-and-advisory-telemetry.md)), custom YAML SAST rules ([ADR 0011](./docs/adr/0011-declarative-yaml-custom-sast-rules.md)), live `FIRST.org` EPSS + `CISA KEV` & `pnpm`/`yarn` ([ADR 0012](./docs/adr/0012-live-epss-kev-sync-and-pnpm-yarn-lockfiles.md)), OpenSSF Silver hardening | [Milestone `v0.2.0`](https://github.com/fike/uirapia/milestone/1) |
| **`v0.3.0` (`2026 Q4 – 2027 Q1`)** | Bounded `bun.lock` JSONC reachable SCA (`#70` — on `main`), LSP `didSave`/YAML rule cache & bounded MCP `uirapia_scan` pagination (`#67` — on `main`), advisory cache freshness guardrails & `--require-fresh-advisories` (`#76`), shell-free `--git-history=auto` CAS sandbox fallback (`#77`), OSV CVSS/range accuracy & `AdvisoryEntry` interval schema (`#78`, `#79`, `#83`, `#84`, `#87`), CLI/MCP/LSP/SARIF/VEX/CycloneDX & `uirapia/v2` fingerprint hardening (`#80`–`#82`, `#85`, `#86`, `#88`–`#91`), hybrid Sumex CI + thin GitHub OIDC plane (`#57` — on `main`), built-in Sumex pipeline security rules `UIRAPIA-SUMEX-001..004` (`#58`), and factual doc/governance parity (`#68`, `#74` — on `main`) | [Milestone `v0.3.0`](https://github.com/fike/uirapia/milestone/2) |
| **`v0.4.0` (`2027 Q1–Q2`)** | Compact `CISA Vulnrichment` SSVC signals (`#22`), deterministic `SSVC v2.1` + `BOD 26-04` decisions (`#23`), `OASIS CSAF 2.0` VEX (`#24`), `CycloneDX 1.6` `AIBOM` + `OmniBOR` (`#25`), and multi-domain attack-chain correlation (`#26`) | [Milestone `v0.4.0`](https://github.com/fike/uirapia/milestone/4) |
| **`v0.5.0 – v1.0.0` (`2027 Q3–Q4`)** | Bounded cross-function taint summaries, workspace-confined SARIF autofix (`--dry-run`), bit-for-bit reproducible release builds (`SOURCE_DATE_EPOCH`), and `v1.0.0` SemVer schema freeze | [`docs/explanation/roadmap.md`](./docs/explanation/roadmap.md) |

## Explicit Non-Goals

- No mandatory Docker daemon or external language VMs (`JVM`, `Python`, `Node.js`, `OPA/Rego`).
- No background telemetry or outbound network connections during `scan`, `image`, `sbom`, `advisories status`, `plugin list|verify`, `rules`, `merge`, `mcp`, or `lsp` (`plugin run` executes only operator-trusted external binaries).
- No proprietary feature gating or copyleft/source-available dependencies (`Apache-2.0` only via `deny.toml`).

## Version Maintenance & Upgrade Policy

- The latest minor release (`0.2.x` / `main`) receives active security patches and advisory updates; upgrade cleanly via `install.sh --version <tag>` or `cargo install uirapia --locked`, and uninstall via `install.sh --uninstall` or `cargo uninstall uirapia`.
- JSON, `SARIF 2.1.0`, `CycloneDX 1.6`, and `OpenVEX v0.2.0` outputs maintain backward-compatible additive evolution; any breaking changes include explicit migration instructions in [`CHANGELOG.md`](./CHANGELOG.md).
