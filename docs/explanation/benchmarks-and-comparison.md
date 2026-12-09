# Empirical Benchmarks & Competitor Comparison

<!-- SPDX-License-Identifier: Apache-2.0 -->

## 1. Benchmark Methodology

To evaluate Uirapia against established open-source AppSec scanners under realistic production workloads, all tools were benchmarked **head-to-head on the same host** (`AMD Ryzen AI Max+ 395`, 32 threads, 89 GiB RAM, Linux `x86_64`) using `/usr/bin/time -v` to record wall-clock latency and peak resident memory (`Max RSS`).

### Evaluated Scanners
- **Uirapia `v0.1.0`** (`Rust 2024`, `Apache-2.0`) — All-in-one SAST (`Tree-sitter`), Secrets (`SIMD + entropy`), Reachable SCA, and `IaC`/`MCP`.
- **OpenGrep `v2.1.0`** (`OCaml + Python`, `LGPL-2.1`) — Community open-source fork of **Semgrep** running the official `opengrep-rules` repository.
- **Trivy `v0.77.0`** (`Go`, `Apache-2.0`) — `trivy fs --scanners vuln,secret,misconfig` with vulnerability and Java databases pre-warmed prior to timing (`--skip-db-update --skip-java-db-update`).
- **OSV-Scanner `v2.7.1`** (`Go`, `Apache-2.0`) — Google's official `OSV.dev` lockfile scanner.
- **Gitleaks `v8.30.1`** (`Go`, `MIT`) — `gitleaks dir` filesystem secret scanner.
- **Horusec `v2.8.0` (`stand_alone`)** (`Go`, `Apache-2.0`) — Standalone zero-Docker release binary of legacy Horusec.

### Target Workloads (Latest 2025 Releases + Ground-Truth Corpora)
1. **Python:** `django/django` (`6.0`, `5,529` files)
2. **TypeScript / JS:** `nestjs/nest` (`v11.1.11`, `2,110` files)
3. **Go / React:** `prometheus/prometheus` (`v3.8.1`, `1,506` files)
4. **Rust:** `astral-sh/uv` (`0.9.21`, `1,154` files)
5. **Java:** `spring-projects/spring-boot` (`v4.0.1`, `11,054` files)
6. **PHP:** `laravel/framework` (`v12.44.0`, `2,993` files)
7. **C:** `curl/curl` (`curl-8_17_0`, `4,149` files)
8. **Ruby on Rails / TSX:** `mastodon/mastodon` (`v4.5.3`, `9,188` files)
9. **C++ (Additional Uirapia Scale Test):** `bitcoin/bitcoin` (`v30.0`, `2,726` files — scanned in `2,480 ms`)
10. **Controlled Corpora:** `horusec-examples-vulnerabilities` and Uirapia's paired `unsafe`/`safe`/`MCP` ground-truth suite (`testdata/corpus`).

---

## 2. Aggregate Footprint, Memory & Throughput (8 Flagship 2025 Repos — 37,683 Files)

![Aggregate Throughput and Peak Memory Benchmark Chart](../assets/benchmark-throughput-memory.svg)

| Scanner | Engines Executed | Binary (`MiB`) | Peak RAM (`RSS`) | Total Scan Time (`s`) | Uirapia Speedup |
| :--- | :--- | ---: | ---: | ---: | :--- |
| **Uirapia `v0.1.0` (Offline)** | **SAST + Secrets + SCA + IaC/MCP** | **17.5** | **180.8 MB** | **2.08 s** | **1.0x (reference)** |
| **Uirapia `v0.1.0` (+ OSV Cache)** | **SAST + Secrets + Full OSV Reachable + IaC/MCP** | **17.5** | **183.3 MB** | **2.56 s** | **0.81x (`+0.48 s`)** |
| **Gitleaks `v8.30.1`** | Secrets only | 20.9 | 123.1 MB | 9.21 s | **4.4x faster** |
| **Trivy `v0.77.0`** | SCA + Secrets + IaC *(no SAST)* | 169.1 *(+700 MB DB)* | 261.2 MB | 10.22 s | **4.9x faster** |
| **Horusec `v2.8.0` (`stand_alone`)** | Partial Regex + Leaks *(no Docker)* | 21.0 | 290.8 MB | 34.02 s | **16.4x faster** |
| **OpenGrep `v2.1.0` (Semgrep OSS)** | SAST AST only | 154.2 *(+YAML repo)* | **1,206.5 MB** | 37.18 s | **17.9x faster** |
| **OSV-Scanner `v2.7.1`** | SCA only (`OSV.dev`) | 55.5 | 114.1 MB | 66.32 s | **31.9x faster** |

---

## 3. Per-Repository Latency & Peak Memory (`ms` / `MB RSS`)

| Workload (Files) | Uirapia Offline | Uirapia (+OSV) | Trivy `v0.77` | Gitleaks `v8.30` | OpenGrep `v2.1` | Horusec `v2.8` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **`django`** (`5,529` py) | **273 ms** (`156 MB`) | **227 ms** (`161 MB`) | 994 ms (`232 MB`) | 1,328 ms (`107 MB`) | 10,638 ms (`908 MB`) | 3,294 ms (`286 MB`) |
| **`nest`** (`2,110` ts/js) | 490 ms (**`40 MB`**) | 689 ms (`41 MB`) | 693 ms (`231 MB`) | **355 ms** (`93 MB`) | 1,122 ms (`651 MB`) | 1,774 ms (`150 MB`) |
| **`prometheus`** (`1,506` go/tsx) | **327 ms** (`134 MB`) | **442 ms** (`132 MB`) | 1,044 ms (`261 MB`) | 1,195 ms (`103 MB`) | 2,860 ms (`915 MB`) | 7,552 ms (`206 MB`) |
| **`uv`** (`1,154` rs) | **152 ms** (`156 MB`) | **198 ms** (`158 MB`) | 824 ms (`239 MB`) | 947 ms (`107 MB`) | 1,794 ms (`1,030 MB`) | 2,915 ms (`214 MB`) |
| **`spring-boot`** (`11,054` java) | **365 ms** (`99 MB`) | **428 ms** (`100 MB`) | 2,693 ms (`239 MB`) | 2,229 ms (`111 MB`) | 10,357 ms (`821 MB`) | 3,787 ms (`291 MB`) |
| **`laravel`** (`2,993` php) | **223 ms** (`181 MB`) | **275 ms** (`183 MB`) | 698 ms (`219 MB`) | 562 ms (`103 MB`) | 2,409 ms (`682 MB`) | 2,057 ms (`220 MB`) |
| **`curl`** (`4,149` c) | **119 ms** (`79 MB`) | **130 ms** (`83 MB`) | 760 ms (`217 MB`) | 891 ms (`103 MB`) | 2,230 ms (`1,207 MB`) | 1,527 ms (`153 MB`) |
| **`mastodon`** (`9,188` rb/tsx) | **127 ms** (`97 MB`) | **169 ms** (`100 MB`) | 2,516 ms (`259 MB`) | 1,708 ms (`123 MB`) | 5,767 ms (`830 MB`) | 11,113 ms (`259 MB`) |
| **`horusec-examples`** (multi) | **11.5 ms** (`15 MB`) | **15.4 ms** (`15 MB`) | 658 ms (`190 MB`) | 386 ms (`90 MB`) | 844 ms (`670 MB`) | 515 ms (`151 MB`) |
| **`testdata/corpus`** (ground-truth) | **6.1 ms** (**`11 MB`**) | — | 448 ms (`183 MB`) | 233 ms (`62 MB`) | 592 ms (`399 MB`) | 26 ms (`43 MB`) |

---

## 4. Detection Precision, False Positives & Reachability

### 4.1. Paired Ground-Truth Corpus (`testdata/corpus`)
`testdata/corpus` pairs `unsafe.*` vulnerabilities across Python, JS/TS, Go, Rust, Java, PHP, C/C++, Ruby, Secrets, and `MCP` configs with `safe.*` false-positive traps (parameterized SQL, multi-argument `execvp`/`system`, comments, `${ENV_VAR}` placeholders, version-pinned `.mcp.json`):

| Metric | Uirapia `v0.1.0` | OpenGrep `v2.1.0` | Horusec `v2.8.0` | Trivy `v0.77.0` | Gitleaks `v8.30.1` |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **True Positives on `unsafe.*`** | **24** | 21 | 2 | 0 *(no SAST)* | 0 |
| **Agentic `MCP` Detections** | **3 / 3** | 0 / 3 | 0 / 3 | 0 / 3 | 0 / 3 |
| **False Positives on `safe.*`** | **0** | 1 | **3** | 0 | 0 |
| **Corpus Precision** | **100.0%** | 95.5% | 40.0% | N/A | N/A |

### 4.2. SCA Transitive Noise Reduction via Reachability
On the five 2025 repositories containing dependency lockfiles (`nest`, `prometheus`, `uv`, `mastodon`, `spring-boot`), flat vulnerability scanners (`OSV-Scanner`: `2,123` alerts; `Trivy`: `891` alerts) treat every transitive dependency equally. Uirapia's `advisories sync` + `scan` pipeline identified `1,610` unique package-CVE matches and automatically partitioned them by workspace import reachability:

![SCA Source Reachability Noise Reduction Chart](../assets/benchmark-sca-reachability.svg)

| Repository (2025 Snapshot) | Total Synced SCA Findings | `reachable: true` (`High` Confidence) | `reachable: false` (`Low` Confidence) | Transitive Noise Reduction |
| :--- | ---: | ---: | ---: | ---: |
| **`nest v11.1.11`** (`npm`) | 449 | **74** | 375 | **-83.5%** |
| **`prometheus v3.8.1`** (`Go` + `npm`) | 552 | **230** | 322 | **-58.3%** |
| **`uv 0.9.21`** (`Cargo` + `PyPI`) | 325 | **71** | 254 | **-78.2%** |
| **`mastodon v4.5.3`** (`RubyGems`) | 154 | **58** | 96 | **-62.3%** |
| **`spring-boot v4.0.1`** (`Gradle` + `npm`) | 130 | **10** | 120 | **-92.3%** |
| **Combined Total** | **1,610** | **443** | **1,167** | **-72.5%** |

For example, in `mastodon v4.5.3`, critical 2026 advisories on `activestorage@8.0.3` are automatically downgraded to `reachable: false` because Mastodon uses Paperclip rather than importing Rails `ActiveStorage`, whereas `doorkeeper@5.8.2` (`CVE-2026-115472`) is prioritized as `reachable: true`.

---

## 5. Honest Capability Matrix & Trade-Offs

| Capability | Uirapia `v0.1.0` | OpenGrep / Semgrep | Trivy `v0.77` | OSV-Scanner `v2.7` | Horusec `v2.8` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Permissive License (`Apache-2.0` / `MIT`)** | Yes (`Apache-2.0`) | No (`LGPL-2.1` / Commercial Pro) | Yes (`Apache-2.0`) | Yes (`Apache-2.0`) | Yes *(archived upstream)* |
| **Compact Zero-Docker Single Binary** | **17.5 MiB** | 154 MiB + YAML repo | 169 MiB + 700 MB DB | 55.5 MiB | 21 MiB *(crippled without Docker)* |
| **AST SAST Across 9 Languages** | Built-in | Built-in (`>2,000` YAML rules) | None | None | Partial regex without Docker |
| **Source-Level SCA Reachability** | **Built-in (9 ecosystems)** | Commercial Semgrep Supply Chain only | None | Experimental / limited | None |
| **AI Agent (`mcp.json` / `SKILL.md`) Audit** | **Built-in (`MCP-001..003`)** | Not built-in | None | None | None |
| **Embedded `MCP` + UTF-16 `LSP` Servers** | **Built-in** | Partial LSP | Separate plugin | None | None |
| **Cross-File / Inter-procedural Taint** | Intraprocedural (`v0.1`) | Commercial Semgrep Pro | N/A | N/A | None |
| **OCI Container Image & Cloud CSPM** | Planned (`ADR 0003`) | None | **Market leader** | Partial | None |
| **Terraform / Kubernetes / Helm IaC** | Planned (`ADR 0003`) | Yes | **Market leader** | None | Partial (Docker) |
