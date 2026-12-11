# Uirapia Project Roadmap (`ROADMAP.md`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

Uirapia publishes a transparent **12-month+ roadmap** alongside explicit non-goals and upgrade policies. All upcoming features and architecture proposals are tracked in English [GitHub Issues](https://github.com/fike/uirapia/issues) and [Milestones](https://github.com/fike/uirapia/milestones).

For the full engineering specification, see [`docs/explanation/roadmap.md`](./docs/explanation/roadmap.md).

## Timeline Overview (`2026 Q4 – 2027 Q4`)

| Target | Focus Areas | Tracking |
| :--- | :--- | :--- |
| **`v0.2.0` (`2026 Q4`)** | K8s/Helm & Terraform IaC (`ADR 0005`), `CycloneDX 1.6` & `OpenVEX v0.2.0` (`ADR 0006`), streaming `--git-history` (`ADR 0007`), zero-Docker `uirapia image` (`ADR 0008`), SHA-256 subprocess plugins (`ADR 0009`), MCP triage (`ADR 0010`), custom YAML SAST rules (`ADR 0011`), live `FIRST.org` EPSS + `CISA KEV` & `pnpm`/`yarn` (`ADR 0012`), OpenSSF Silver hardening | [Milestone `v0.2.0`](https://github.com/fike/uirapia/milestone/1) |
| **`v0.3.0` (`2027 Q1–Q2`)** | Compact `CISA Vulnrichment` SSVC signals (`#22`), deterministic `SSVC v2.1` + `BOD 26-04` decisions (`#23`), `OASIS CSAF 2.0` VEX (`#24`), `CycloneDX 1.6` `AIBOM` + `OmniBOR` (`#25`), multi-domain attack-chain correlation (`#26`) | [Milestone `v0.3.0`](https://github.com/fike/uirapia/milestone/2) |
| **`v0.4.0 – v1.0.0` (`2027 Q3–Q4`)** | Bounded cross-function taint summaries, workspace-confined SARIF autofix (`--dry-run`), bit-for-bit reproducible release builds (`SOURCE_DATE_EPOCH`), and `v1.0.0` SemVer schema freeze | [`docs/explanation/roadmap.md`](./docs/explanation/roadmap.md) |

## Explicit Non-Goals

- No mandatory Docker daemon or external language VMs (`JVM`, `Python`, `Node.js`, `OPA/Rego`).
- No background telemetry or outbound network connections during `scan`, `image`, `sbom`, `mcp`, or `lsp`.
- No proprietary feature gating or copyleft/source-available dependencies (`Apache-2.0` only via `deny.toml`).

## Version Maintenance & Upgrade Policy

- The latest minor release receives active security patches and advisory updates; upgrade cleanly via `install.sh --version <tag>` or `cargo install uirapia --locked`, and uninstall via `install.sh --uninstall` or `cargo uninstall uirapia`.
- JSON, `SARIF 2.1.0`, `CycloneDX 1.6`, and `OpenVEX v0.2.0` outputs maintain backward-compatible additive evolution; any breaking changes include explicit migration instructions in [`CHANGELOG.md`](./CHANGELOG.md).
