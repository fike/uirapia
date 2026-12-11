# Uirapia

<!-- SPDX-License-Identifier: Apache-2.0 -->

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17996/badge)](https://www.bestpractices.dev/projects/17996)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/fike/uirapia/badge)](https://scorecard.dev/viewer/?uri=github.com/fike/uirapia)

**Uirapia** *(pronounced `/ˌwɪr.əˈpiː.ə/` — **"wee-ruh-PEE-uh"**)* is an open-source, zero-Docker, single-binary **Application Security (AppSec) engine** written in **Rust 2024** under the **Apache License 2.0**—engineered from the ground up for **sub-second Developer Experience** and **AI Code Agents**.

- **Website:** [https://fike.github.io/uirapia/](https://fike.github.io/uirapia/)
- **Documentation Portal:** [https://fike.github.io/uirapia/docs/](https://fike.github.io/uirapia/docs/)

> **What's in the name?** **Uirapia** is a portmanteau of two iconic birds of the Americas: the **Uirapuru** *(the legendary Amazonian songbird whose clear call cuts through the noise of the rainforest — **high signal, zero noise**)* and the **Harpia** *(the Harpy Eagle, *Harpia harpyja*, an apex raptor renowned for razor-sharp canopy vision — **surgical vulnerability detection**)*.

---

## Motivation: Why Uirapia Exists

Modern software engineering has fundamentally changed—AI Code Agents (**Antigravity / Gemini CLI**, **Claude Code**, **Cursor**, **GitHub Copilot**, **OpenAI Codex**, **OpenCode**) now generate and refactor thousands of lines of code per session. Yet existing open-source security scanners fall into three painful traps:

1. **Legacy Container Orchestrators (e.g., Horusec):** Copy entire workspaces to temporary folders and spawn 12+ root-privileged Docker containers (`Bandit`, `Brakeman`, `SpotBugs`, `Gosec`), breaking rootless CI, stalling developer machines, and falling back to high-noise regexes when Docker is disabled.
2. **Monolithic & High-Memory Scanners (e.g., Semgrep / OpenGrep, Trivy):** Consume `150–170 MiB` per binary (plus `~700 MB` of local databases), spike past `1 GiB` of RSS memory, take `10–35+ seconds` on mid-sized monorepos—too slow for synchronous AI-agent edit hooks—or shift critical capabilities (like SCA reachability) behind proprietary licenses.
3. **Zero Awareness of the Agentic Attack Surface:** Traditional scanners flood teams with hundreds of unreachable transitive CVEs while completely ignoring **MCP server hijacking** (`mcp.json`), **prompt-injection poisoning** in `SKILL.md` / `AGENTS.md`, and **Trojan-Source BiDi** overrides (`CVE-2021-42574`).

**Uirapia** solves all three in a single, memory-safe Rust binary (`#![forbid(unsafe_code)]`):
- **Fast Single-Pass Engine:** Reads and decodes each workspace file **once** in parallel (`ignore` + `rayon`), dispatching in-memory buffers across **Tree-sitter SAST** (27 built-in AST rules + declarative YAML custom rule packs via `--rules` / `[rules]`), **SIMD + Entropy Secrets**, **Reachable SCA**, and **IaC / Agentic Config** auditors simultaneously.
- **72.5% Less SCA Noise via Source Reachability:** Correlates lockfile advisories (`OSV.dev`, `EPSS`, `CISA KEV`) against actual workspace `use` / `import` / `require` / `#include` statements across 9 language ecosystems.
- **Offline by Default, Live OSV + EPSS/KEV When Wanted:** `uirapia scan` makes zero network calls; `uirapia advisories sync` queries `OSV.dev` in batches over `rustls`, enriches matched CVEs with `FIRST.org` `EPSS` (probability + `epss_percentile`) and `CISA KEV`, and caches `.uirapia-advisories.json` locally.
- **Native Protocols (`SARIF` + `CycloneDX 1.6` + `OpenVEX v0.2.0` + `MCP` + `LSP`):** Emits native `CycloneDX 1.6` SBOMs (`uirapia sbom`) and reachability-backed `OpenVEX v0.2.0` triage documents (`--format openvex`, bidirectional `--baseline`), alongside `uirapia mcp`, UTF-16 `uirapia lsp`, and OASIS SARIF 2.1.0 merging.

---

## Language, Lockfile & Security Coverage (`main` — 52 Built-in Rules)

| Ecosystem | SAST (`Tree-sitter` AST) | SCA Lockfiles & Manifests | Import Reachability |
| :--- | :--- | :--- | :--- |
| **Python** | Command/SQL injection, `pickle`/`yaml.load`/`eval`, weak crypto/TLS (`PY-001..004`) | `requirements*.txt`, `poetry.lock`, `uv.lock` (`PyPI`) | `import` / `from ... import` (`yaml` -> `PyYAML`, `PIL` -> `Pillow`) |
| **JavaScript / TypeScript / TSX** | `eval`/`new Function`, DOM XSS (`innerHTML`, `dangerouslySetInnerHTML`), shell exec (`JS-001..003`) | `package-lock.json` v1/v2/v3, `pnpm-lock.yaml` v5.4–v9, `yarn.lock` v1/Berry v2+ (`npm`) | ESM `import`, dynamic `import()`, CJS `require()` (`@scope/pkg`) |
| **Go** | `exec.Command` (`sh -c`), `InsecureSkipVerify`, `md5`/`sha1` (`GO-001..003`) | `go.mod` (`v2+` module-aware) | Single & block `import "..."` |
| **Rust** | Shell `Command::new`, `unsafe` audit, `danger_accept_invalid_certs` (`RS-001..002`) | `Cargo.lock` (`crates.io`) | `use`, `extern crate`, path `crate_name::` |
| **Java** | `Runtime.exec`/`ProcessBuilder`, JDBC/JPA SQLi, TLS/XXE/SHA-1, `ObjectInputStream` (`JAVA-001..004`) | `pom.xml` (`${prop}` aware), `build.gradle`, `build.gradle.kts` (`Maven`) | `import` (`log4j`, `snakeyaml`, `jackson`, `spring`, etc.) |
| **PHP** | Shell exec, PDO/Eloquent/mysqli SQLi, `echo` XSS, `unserialize`/`eval`/LFI, `define` secrets (`PHP-001..005`) | `composer.lock` (`Packagist`) | PSR-4 `use Vendor\Package\...` |
| **C / C++** | `gets`/`strcpy`/`sprintf`/`scanf("%s")`, format-string, `system`/`popen`, branch-aware UAF/double-free (`CPP-001..004`) | `conanfile.txt`, `vcpkg.json` | `#include <...>` / `"..."` |
| **Ruby / Rails** | Single-arg `system`/backticks, ActiveRecord SQLi, `Marshal`/`YAML.load`/`eval`, `.html_safe`/CSRF bypass (`RB-001..004`) | `Gemfile.lock` (`RubyGems`, 4-segment SemVer) | `require`, `ActionController::`, `ActiveRecord::`, `puma.rb` |
| **Secrets (Cross-Language)** | `Aho-Corasick` SIMD prefilter + `Regex` + Shannon entropy + cross-engine snippet scrubbing + streaming `.git` history (`--git-history`) (`SEC-001..004`) | — | — |
| **IaC, Cloud, Containers & AI Agents** | Kubernetes & Helm YAML (`K8S-001..005`), Terraform/OpenTofu `.tf`/`.tofu`/`.json` (`TF-001..005`), OCI image config (`IMG-001..003` + `apk`/`dpkg`/lockfiles via `uirapia image`), `mcp.json` (`MCP-001..002`), `SKILL.md`/`AGENTS.md` prompt injection & BiDi (`MCP-003`), GitHub Actions (`GHA-001..002`), `Dockerfile` (`DOCKER-001..002`) | `lib/apk/db/installed`, `var/lib/dpkg/status*`, `.dist-info/METADATA`, `node_modules/*/package.json` | — |

---

## Empirical Performance & Accuracy Benchmark

Measured via `/usr/bin/time -v` on Linux `x86_64` (`AMD Ryzen AI Max+ 395`, 32 threads) across the **latest 2025 releases of 8 flagship open-source repositories** (`django 6.0`, `nestjs v11.1.11`, `prometheus v3.8.1`, `astral-sh/uv 0.9.21`, `spring-boot v4.0.1`, `laravel/framework v12.44.0`, `curl 8.17.0`, and `mastodon v4.5.3` — **37,683 files total**):

![Uirapia Empirical Throughput and Memory Benchmark](./docs/assets/benchmark-throughput-memory.svg)

| Scanner | Active Engines | Binary Size | Peak RAM (`RSS`) | Total Time (8 Repos) | Uirapia Speedup |
| :--- | :--- | ---: | ---: | ---: | :--- |
| **Uirapia `v0.1.0` (Offline)** | **SAST + Secrets + Reachable SCA + IaC/MCP** | **17.5 MiB** | **164.0 MB** | **1.29 s** | **1.0x (baseline)** |
| **Uirapia `v0.1.0` (+ Live OSV DB)** | **SAST + Secrets + Full OSV Reachable + IaC/MCP** | **17.5 MiB** | **162.4 MB** | **1.49 s** | **0.87x (`+0.20 s`)** |
| **Gitleaks `v8.30.1`** | Secrets only | 20.9 MiB | 123.1 MB | 9.21 s | **7.1x faster** |
| **Trivy `v0.77.0`** *(warmed DB)* | SCA + Secrets + IaC *(no SAST)* | 169.1 MiB *(+700 MB DB)* | 261.2 MB | 10.22 s | **7.9x faster** |
| **Horusec `v2.8.0`** *(standalone)* | Partial Regex + Leaks *(no Docker)* | 21.0 MiB | 290.8 MB | 34.02 s | **26.4x faster** |
| **OpenGrep `v2.1.0`** *(Semgrep OSS)* | SAST AST only | 154.2 MiB *(+YAML repo)* | **1,206.5 MB** | 37.18 s | **28.8x faster** |
| **OSV-Scanner `v2.7.1`** | SCA only | 55.5 MiB | 114.1 MB | 66.32 s | **51.4x faster** |

Key highlights from the [full benchmark & comparison study](./docs/explanation/benchmarks-and-comparison.md):
- **Fast per-repository scans** (`uv` `1,154` files in `51 ms` / `42 MB`, `mastodon` `9,188` files in `68 ms` / `47 MB`, `curl` `4,149` files in `73 ms` / `62 MB`, `django` `5,529` files in `137 ms` / `111 MB`, `spring-boot` `11,054` files in `178 ms` / `43 MB`)—fast enough for synchronous editor save hooks and AI-agent commit guards.
- **Mega-repository linear scaling:** `PostgreSQL` (`7,711` files) in `259 ms` (`140.4 MB` RSS), `Kubernetes` (`25,621` files) in `484 ms` (`324.5 MB` RSS), and the **`Linux Kernel`** (`97,111` files) in `2.28 s` (`337.4 MB` RSS).
- **72.5% SCA noise reduction:** Across `nest`, `prometheus`, `uv`, `mastodon`, and `spring-boot`, Uirapia separated **443 `reachable: true`** vulnerabilities from **1,167 `reachable: false`** transitive alerts (`1,610` total OSV findings).
- **100% precision on paired ground-truth fixtures (`testdata/corpus`):** `24/24` unsafe code/secret hits, `3/3` MCP poisoning hits, and **`0` false positives** on safe idioms in `3.5 ms` (`11.7 MB` RSS).

---

## Quick Start

### 1. Install `uirapia`

**Shell Installer (`curl | sh` — Linux & macOS `x86_64` / `ARM64`, verifies `SHA256SUMS.txt`):**

```bash
# Install latest release to ~/.local/bin
curl -fsSL https://raw.githubusercontent.com/fike/uirapia/main/install.sh | sh

# Or pin a specific version & directory (honors PREFIX and DESTDIR staging)
curl -fsSL https://raw.githubusercontent.com/fike/uirapia/main/install.sh | sh -s -- --version v0.2.0 --dir /usr/local/bin

# Cleanly uninstall the binary installed by install.sh
curl -fsSL https://raw.githubusercontent.com/fike/uirapia/main/install.sh | sh -s -- --uninstall
```

**Verify Release Signatures & SLSA Build Provenance (Sigstore Cosign + GitHub Attestations):**

```bash
# Verify GitHub SLSA Build Provenance attestation for SHA256SUMS.txt
gh attestation verify SHA256SUMS.txt --repo fike/uirapia

# Or verify the keyless Sigstore Cosign bundle directly (for v0.2.0+ tagged releases)
cosign verify-blob \
  --use-signed-timestamps \
  --bundle SHA256SUMS.txt.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp 'https://github\.com/fike/uirapia/\.github/workflows/release\.yml@refs/tags/v.*' \
  SHA256SUMS.txt
```

**Direct Binary Download (`curl` + `sha256sum` + `tar`, no wrapper script):**

```bash
curl -fsSLO https://github.com/fike/uirapia/releases/download/v0.2.0/uirapia-v0.2.0-x86_64-unknown-linux-gnu.tar.gz
curl -fsSLO https://github.com/fike/uirapia/releases/download/v0.2.0/SHA256SUMS.txt
sha256sum --check --ignore-missing SHA256SUMS.txt
tar -xzf uirapia-v0.2.0-x86_64-unknown-linux-gnu.tar.gz
sudo install -m 755 uirapia-v0.2.0-x86_64-unknown-linux-gnu/uirapia /usr/local/bin/uirapia
```

*(Pre-built archives for Linux, macOS, and Windows `AMD64`/`ARM64` are available on [GitHub Releases](https://github.com/fike/uirapia/releases).)*

**Cargo (`crates.io`) or Build from Source (Rust `1.90+`):**

```bash
# Install from crates.io (or `cargo uninstall uirapia` to remove cleanly)
cargo install uirapia --locked

# Or build & verify from a local clone
cargo xtask verify
cargo build --release -p uirapia
```

### 2. Scan Codebases, Diffs, and Live OSV Advisories

```bash
# Fast 100% offline scan (SAST + Secrets + Built-in Reachable SCA + IaC/MCP)
uirapia scan .

# Incremental PR/commit scan (only files changed relative to main)
uirapia scan . --diff origin/main --fail-on high

# Optional: batch-sync live OSV.dev advisories into .uirapia-advisories.json, inspect cache freshness, and scan offline
uirapia advisories sync .
uirapia advisories status .
uirapia scan . --format sarif > results.sarif

# Merge multiple SARIF 2.1.0 reports with fingerprint deduplication
uirapia merge uirapia.sarif external.sarif > combined.sarif

# Emit CycloneDX 1.6 SBOM (fast O(L) inventory or reachability-backed VEX) & OpenVEX v0.2.0
uirapia sbom . --output bom.cdx.json
uirapia scan . --format openvex > triage.openvex.json
```

### 3. Connect AI Code Agents (`MCP`, `LSP`, and Skills Pack)

```bash
# Generate uirapia.toml and install the 4 Apache-2.0 AppSec Agent Skills (.agents/skills/)
uirapia init --agents

# Run Model Context Protocol (MCP 2024-11-05) server over stdio
uirapia mcp

# Run Language Server Protocol (LSP) real-time diagnostics server over stdio
uirapia lsp
```

---

## Workspace Architecture

```text
uirapia/
├── crates/
│   ├── uirapia-core/      # Single-pass walker, UTF-8/UTF-16 LineIndex, BiDi/ANSI sanitizer, OpenVEX baseline
│   ├── uirapia-sast/      # Tree-sitter AST engine (Python, JS/TS/TSX, Go, Rust, Java, PHP, C/C++, Ruby)
│   ├── uirapia-secrets/   # Aho-Corasick SIMD prefilter, Shannon entropy, cross-engine snippet scrubber
│   ├── uirapia-sca/       # 14 lockfile parsers, OSV.dev + FIRST EPSS/CISA KEV sync, import reachability
│   ├── uirapia-iac/       # Kubernetes/Helm, Terraform, MCP/SKILL.md, GitHub Actions, Dockerfiles
│   ├── uirapia-sarif/     # OASIS SARIF 2.1.0, CycloneDX 1.6 SBOM, OpenVEX v0.2.0, and deduplicator
│   ├── uirapia-mcp/       # Confined JSON-RPC 2.0 MCP server with untrusted-snippet fencing
│   ├── uirapia-lsp/       # UTF-16 JSON-RPC 2.0 LSP server for editors and IDEs
│   └── uirapia-cli/       # Single-binary CLI entry point (scan, image, sbom, advisories, plugin, rules, merge, mcp, lsp, init)
├── integrations/agent-pack/ # Distributable Apache-2.0 AppSec skills & reviewer subagent
├── rules/                 # Built-in Apache-2.0 rule descriptors (CWE & OWASP mapped)
├── testdata/corpus/       # Paired unsafe/safe ground-truth fixtures across all engines
└── xtask/                 # Multi-agent adapter projection (.claude, .cursor, .github, .vscode) & CI gates
```

## Documentation (Diátaxis)

- **Online Website & Docs Portal:** [https://fike.github.io/uirapia/](https://fike.github.io/uirapia/) · [https://fike.github.io/uirapia/docs/](https://fike.github.io/uirapia/docs/)
- **Documentation Hub:** [`docs/README.md`](./docs/README.md)
- **Tutorial — Quickstart:** [`docs/tutorials/quickstart.md`](./docs/tutorials/quickstart.md)
- **How-To — AI Agents, MCP, LSP & CI/CD:** [`docs/how-to/ai-agents-and-ci.md`](./docs/how-to/ai-agents-and-ci.md)
- **Reference — CLI & Configuration:** [`docs/reference/cli.md`](./docs/reference/cli.md)
- **Reference — Built-in Rule Catalog (52 Rules):** [`docs/reference/rules.md`](./docs/reference/rules.md)
- **Reference — Releases, Binaries & Changelog:** [`docs/reference/releases.md`](./docs/reference/releases.md) ([`CHANGELOG.md`](./CHANGELOG.md))
- **Explanation — Motivation & Engine Architecture:** [`docs/explanation/motivation-and-architecture.md`](./docs/explanation/motivation-and-architecture.md)
- **Explanation — Empirical Benchmarks & Competitor Comparison:** [`docs/explanation/benchmarks-and-comparison.md`](./docs/explanation/benchmarks-and-comparison.md)
- **Security — STRIDE Threat Model:** [`docs/security/threat-model.md`](./docs/security/threat-model.md)
- **Architecture Decision Records:** [`docs/adr/`](./docs/adr/)

## Multi-Agent Contributor Harness

Uirapia uses a `Write Once, Sync Everywhere` agent harness verified by `cargo xtask verify`:
- **Canonical Engineering Rules:** [`AGENTS.md`](./AGENTS.md)
- **10 OSS Engineering Subagents:** [`.agents/subagents/`](./.agents/subagents/)
- **11 Internal Engineering Skills:** [`.agents/skills/`](./.agents/skills/)

## License

Licensed under the [Apache License, Version 2.0](./LICENSE).
