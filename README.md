# Uirapia

<!-- SPDX-License-Identifier: Apache-2.0 -->

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17996/badge)](https://www.bestpractices.dev/projects/17996)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/fike/uirapia/badge)](https://scorecard.dev/viewer/?uri=github.com/fike/uirapia)

**Uirapia** *(pronounced `/ˌwɪr.əˈpiː.ə/` — **"wee-ruh-PEE-uh"**)* is an open-source, zero-Docker, single-binary **Application Security (AppSec) engine** written in **Rust 2024** (`#![forbid(unsafe_code)]`, Rust `1.90+`) under **Apache-2.0**—built for sub-second developer feedback and AI Code Agents.

- **Website:** [https://fike.github.io/uirapia/](https://fike.github.io/uirapia/) · **Docs Portal:** [https://fike.github.io/uirapia/docs/](https://fike.github.io/uirapia/docs/)
- **New to MCP, Agent Skills, EPSS/KEV, or OpenVEX?** Start with the [Modern AppSec Concepts & Glossary](./docs/explanation/appsec-concepts-and-glossary.md).

> **Why "Uirapia"?** **Uirapuru** *(Amazonian songbird whose clear call cuts through forest noise — high signal, low alert fatigue)* + **Harpia** *(Harpy Eagle — surgical structural vulnerability detection)*.

---

## Why Uirapia

- **Single-Pass, Zero-Docker Core (`< 20 MiB`):** Reads each file once in parallel (`ignore` + `rayon`) and runs **Tree-sitter SAST** (29 built-in AST rules + declarative YAML custom packs), **SIMD + Entropy Secrets** (including streaming `--git-history`), **Reachable SCA**, **Kubernetes/Helm & Terraform IaC**, and **zero-Docker OCI container inspection** (`uirapia image`) without Docker daemons or language VMs.
- **80.0% Less SCA Noise + Operational Risk Prioritization:** Correlates 16 lockfile/manifest formats (`OSV.dev`, **FIRST.org EPSS** *Exploit Prediction Scoring System*, **CISA KEV** *Known Exploited Vulnerabilities*, and **CISA Vulnrichment** SSVC signals) against real **Workspace Import Reachability**, evaluates deterministic **`SSVC v2.1`** + **`CISA BOD 26-04`** SLAs, ingests multi-source **`OASIS CSAF 2.0`** VEX, and correlates deterministic multi-domain **attack chains** (`UIRAPIA-CHAIN-001..005`)—100% offline by default, with opt-in `uirapia advisories sync`.
- **Built for AI Code Agents & Modern Standards:** Audits untrusted `mcp.json`, `SKILL.md`, and `AGENTS.md` files against tool poisoning and prompt injection (`UIRAPIA-MCP-001..003`), while exposing Uirapia itself as a confined offline **Model Context Protocol (`MCP`)** server (`uirapia mcp`, 9 tools with `<untrusted_code_snippet>` fencing), `LSP` editor server, `SARIF 2.1.0`, `CycloneDX 1.6` SBOM/**AIBOM** with **`OmniBOR`** (`gitoid:blob:sha256`) hashes, and `OpenVEX v0.2.0`.

---

## Coverage at a Glance (58 Built-in Rules)

| Domain | Scope | Details |
| :--- | :--- | :--- |
| **SAST (`29` rules + YAML packs)** | Python (`PY-001..003`), JS/TS/TSX (`JS-001..003`), Go (`GO-001..003`), Rust (`RS-001..003`), Java (`JAVA-001..004`), PHP (`PHP-001..005`), C/C++ (`CPP-001..004`), Ruby/Rails (`RB-001..004`) | [Rules Catalog](./docs/reference/rules.md) · [Custom Rules](./docs/how-to/custom-rules-and-plugins.md) |
| **Secrets (`4` rules)** | Cloud/VCS/AI/Payment tokens, PEM keys, high-entropy assignments, cross-engine scrubbing, streaming `--git-history` | [Git History Guide](./docs/how-to/containers-git-history-and-iac.md) |
| **Reachable SCA (`1` rule, `16` formats)** | `Cargo.lock`, `poetry.lock`, `uv.lock`, `requirements*.txt`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `go.mod`, `pom.xml`, `build.gradle*`, `composer.lock`, `conanfile.txt`, `vcpkg.json`, `Gemfile.lock`, plus OCI `apk`/`dpkg` | [SBOM & VEX Guide](./docs/how-to/sbom-openvex-and-sca-triage.md) |
| **Cloud IaC, Containers & Agentic (`24` rules)** | Kubernetes/Helm (`K8S-001..005`), Terraform/OpenTofu (`TF-001..005`), OCI images (`IMG-001..003`), `mcp.json` / `*.mcp.jsonc` / `opencode.json*` / `claude_desktop_config.json` & `SKILL.md`/`AGENTS.md` (`MCP-001..003`), GitHub Actions (`GHA-001..002`), Sumex CI (`SUMEX-001..004`), Dockerfiles (`DOCKER-001..002`) | [IaC & Containers](./docs/how-to/containers-git-history-and-iac.md) · [AI Agents](./docs/how-to/ai-agents-and-ci.md) |

---

## Empirical Performance & Precision

![Uirapia Empirical Throughput and Memory Benchmark](./docs/assets/benchmark-throughput-memory.svg)

- **Head-to-Head (`8` flagship 2025 repos, `37,697` files, `v0.4.0`, `58` rules, `17.73 MiB` binary):** **`0.98 s`** offline (**`-24%`** vs `v0.1.0`'s `1.29 s`; **`0.99 s`** with synced OSV/EPSS/KEV/SSVC) — **9.0x faster** than Trivy `v0.77.0`, **9.6x** than Gitleaks `v8.30.1`, **12.3x** than TruffleHog `v3.101.0`, **116.9x** than OSV-Scanner `v2.8.1`, and **137.3x** than OpenGrep `v2.2.0` (`2,021` YAML rules).
- **Mega-Repository Scaling (`v0.4.0`, `58` rules):** `PostgreSQL` (`7,712` files) in `288.3 ms` (`158.3 MiB` RSS), `Kubernetes` (`25,621` files) in `575.4 ms` (`384.3 MiB` RSS), and the **`Linux Kernel`** (`97,112` files) in `2.52 s` (`378.6 MiB` RSS; `2.4x` more C/C++ findings detected vs `v0.2.0`).
- **Precision, OCI & Noise Reduction (`v0.4.0`):** **`121/121`** exact expected findings (`28/28` unsafe files) and **`0/29`** false positives (`100.0%` precision) in **`8.2 ms` / `15.6 MiB` RSS** on `testdata/corpus`, **`-80.0%`** SCA noise reduction on the 5 flagship lockfile repos (`1,834` → `366` reachable; `2` `Act` / `9` `Attend` SSVC), **`16.3 MiB`** RSS streaming `node:24-bookworm` (`407 MiB` tar), and **`1.06 ms`** cold-start / **`17.8 ms`** `--diff HEAD~1`. Reproducible harness: [`scripts/bench/run_benchmarks.py`](./scripts/bench/run_benchmarks.py) · [full benchmark study](./docs/explanation/benchmarks-and-comparison.md).

---

## Quick Start

### 1. Install `uirapia`

```bash
# Linux & macOS (x86_64 / ARM64 — verifies SHA256SUMS.txt / SHA256SUMS.macos.txt automatically)
curl -fsSL https://raw.githubusercontent.com/fike/uirapia/main/install.sh | sh

# Or install via Cargo (Rust 1.90+)
cargo install uirapia --locked
```

For Windows archives, manual `tar` downloads, `PREFIX`/`DESTDIR` staging, and **SLSA Build Provenance + Sigstore Cosign** verification, see [Releases & Pre-Built Binaries](./docs/reference/releases.md).

### 2. Scan Code, Git History, Containers & SBOMs

```bash
# Fast 100% offline scan (SAST + Secrets + Reachable SCA + IaC/Agentic)
uirapia scan .

# PR diff + Git commit history secret sweep
uirapia scan . --diff origin/main --git-history --fail-on high

# Optional: sync live OSV.dev + FIRST.org EPSS + CISA KEV advisories and emit SARIF / SBOM / OpenVEX
uirapia advisories sync .
uirapia sbom . --with-vex --output bom-vex.cdx.json
uirapia scan . --format openvex > triage.openvex.json

# Zero-Docker container archive inspection (no daemon, zero disk extraction)
docker save alpine:3.20 | zstd -1 -o alpine.tar.zst && uirapia image alpine.tar.zst
```

### 3. Connect AI Code Agents & Editors

```bash
uirapia init --agents   # Generate uirapia.toml + install Apache-2.0 AppSec skills
uirapia mcp             # Start offline, workspace-confined MCP server (9 tools)
uirapia lsp             # Start real-time LSP editor diagnostics server
```

---

## Documentation (Diátaxis) & Governance

| Quadrant | Guides |
| :--- | :--- |
| **Tutorial** | [Quickstart: First Scan, Live Advisory Sync & Suppression](./docs/tutorials/quickstart.md) · [Reading Findings & Fixing Vulnerabilities](./docs/tutorials/reading-and-fixing-findings.md) |
| **How-To Guides** | [AI Agents (`MCP`, `Skills`), `LSP` & CI/CD](./docs/how-to/ai-agents-and-ci.md) · [SBOM (`CycloneDX 1.6`), `OpenVEX` & SCA Triage](./docs/how-to/sbom-openvex-and-sca-triage.md) · [Containers, Git History & Cloud IaC](./docs/how-to/containers-git-history-and-iac.md) · [Custom YAML Rules & Zero-Trust Plugins](./docs/how-to/custom-rules-and-plugins.md) |
| **Reference** | [CLI, Flags, `uirapia.toml` & MCP Schemas](./docs/reference/cli.md) · [Built-in Rules Catalog (58 Rules)](./docs/reference/rules.md) · [Releases, Checksums & Signatures](./docs/reference/releases.md) ([`CHANGELOG.md`](./CHANGELOG.md)) |
| **Explanation** | [Modern AppSec Concepts & Glossary](./docs/explanation/appsec-concepts-and-glossary.md) · [Motivation & Single-Pass Architecture](./docs/explanation/motivation-and-architecture.md) · [Empirical Benchmarks](./docs/explanation/benchmarks-and-comparison.md) · [Roadmap (`2026–2027`)](./docs/explanation/roadmap.md) · [ADRs (`0001–0019`)](./docs/adr/) |
| **Security & Governance** | [Security Policy](./SECURITY.md) · [Assurance Case](./docs/security/assurance-case.md) · [STRIDE Threat Model](./docs/security/threat-model.md) · [Contributing](./CONTRIBUTING.md) · [Governance](./GOVERNANCE.md) · [Roadmap Summary](./ROADMAP.md) · [Agent Harness (`AGENTS.md`)](./AGENTS.md) |

Full index: [`docs/README.md`](./docs/README.md).

## License

Licensed under the [Apache License, Version 2.0](./LICENSE).
