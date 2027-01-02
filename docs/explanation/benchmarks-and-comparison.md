# Empirical Benchmarks & Competitor Comparison

<!-- SPDX-License-Identifier: Apache-2.0 -->

## 1. Benchmark Methodology

All `v0.4.0` measurements were reproduced on the **same host** (`AMD Ryzen AI Max+ 395 w/ Radeon 8060S`, 32 threads, `89.7 GiB` RAM, Linux `7.0.0` `x86_64`) using the committed, stdlib-only Python harness [`scripts/bench/run_benchmarks.py`](https://github.com/fike/uirapia/blob/main/scripts/bench/run_benchmarks.py).

- **Timing & Memory Protocol:** Every command executes **`1` warmup run followed by `3` timed runs** (`10` runs for `--version`, `5` runs for `--diff`). Wall-clock latency uses `time.perf_counter()` (median reported), and peak resident memory (`Max RSS`) is parsed from `/usr/bin/time -v` in binary **`MiB`** (`KiB / 1024`). Historical `v0.1.0` figures remain explicitly labeled in `MB` where retained for baseline context.
- **No RAM-Backed Scratch:** All cloned repositories, container archives, and JSON outputs reside on real disk under `/var/tmp/uirapia-bench-work`, never `tmpfs`-backed `/tmp`.

### Evaluated Scanners (`v0.4.0` Round)

| Scanner | Version | License | Binary (`MiB`) | External DB / Rule Pack | Command Mode |
| :--- | :--- | :--- | ---: | :--- | :--- |
| **Uirapia** | `v0.4.0` | `Apache-2.0` | **17.73** | None (built-in `58` rules; opt-in `.uirapia-advisories.json`) | `uirapia scan` (offline & `+OSV`) |
| **Gitleaks** | `v8.30.1` | `MIT` | 20.94 | Built-in | `gitleaks dir` / `gitleaks git` |
| **TruffleHog** | `v3.101.0` | `AGPL-3.0` | 36.33 | Built-in | `trufflehog filesystem/git --no-verification --no-update` |
| **OSV-Scanner** | `v2.8.1` | `Apache-2.0` | 60.02 | Queries live `OSV.dev` | `osv-scanner scan source --recursive` |
| **Syft** *(SBOM only)* | `v1.58.0` | `Apache-2.0` | 88.56 | Built-in | `syft scan dir:<repo> -o cyclonedx-json` |
| **OpenGrep** *(Semgrep OSS fork)* | `v2.2.0` | `LGPL-2.1` | 154.51 | `8.7 MiB` (`2,021` clean YAML rules) | `opengrep scan --config <clean-rules> --no-git-ignore` |
| **Trivy** | `v0.77.0` | `Apache-2.0` | 169.12 | `3.4 GiB` (`1.9 GiB` vuln + `1.6 GiB` Java DB) | `trivy fs --offline-scan --scanners vuln,secret,misconfig --skip-db-update --skip-java-db-update` |

*Note:* **Horusec `v2.8.0`** (`stand_alone`, archived upstream) is retained below strictly as a historical `v0.1.0` baseline reference (`21.0 MiB` binary, `34.02 s`, `290.8 MB` RSS). `OpenGrep`'s clean rule directory excludes `.github/`, `stats/`, and `scripts/` metadata YAMLs because `opengrep v2.2.0` rejects non-rule YAML files and does not follow top-level symlinks. `Trivy` uses `--offline-scan` so multi-module Maven repositories (such as `spring-boot`) do not abort on remote Maven Central HTTP `429` rate limits.

### Target Workloads

1. **8 Flagship 2025 Repositories (exact pinned tags matching `v0.1.0`):** `django/django` (`6.0`), `nestjs/nest` (`v11.1.11`), `prometheus/prometheus` (`v3.8.1`), `astral-sh/uv` (`0.9.21`), `spring-projects/spring-boot` (`v4.0.1`), `laravel/framework` (`v12.44.0`, shallow-cloned to retain `tests/` omitted by `.gitattributes` `export-ignore`), `curl/curl` (`curl-8_17_0`), and `mastodon/mastodon` (`v4.5.3`) — **`37,697` files scanned** by Uirapia `v0.4.0`.
2. **Extra C++ Scale Test:** `bitcoin/bitcoin` (`v30.0`, `2,731` files scanned).
3. **4 Modern `v0.4.0` Workloads:** `GoogleCloudPlatform/microservices-demo` (`v0.10.8`), `modelcontextprotocol/servers` (`v2.10.0`), `elysiajs/elysia` (`1.4.34`, `bun.lock`), and `honojs/hono` (`v5.0.6`, `pnpm-lock.yaml`).
4. **Paired Ground-Truth Corpus:** `testdata/corpus/` (`23` manifests, **`58/58` built-in rules**, `28` unsafe files + `29` clean false-positive traps; PEM, `Cargo.lock`, and minimal OCI `.tar` archives materialized outside Git).
5. **Mega-Repository Scale Stress Test:** `postgres/postgres` (`REL_12_0`, `ae32e88`), `kubernetes/kubernetes` (`v1.22.0`, `b63bb470`), and `torvalds/linux` (`v5.10`, `b3b75d4f1`).
6. **Streaming OCI Container Archives:** `alpine:3.20` (`.tar`, `.tar.gz`, `.tar.zst`, and RFC 8878 skippable-frame `.skippable.tar.zst`), `python:3.13-slim`, `node:24-slim`, and `node:24-bookworm`.

---

## 2. Aggregate Footprint, Memory & Throughput (8 Flagship 2025 Repos — 37,697 Files)

![Aggregate Throughput and Peak Memory Benchmark Chart](../assets/benchmark-throughput-memory.svg)

| Scanner | Engines Executed | Binary (`MiB`) | Peak RAM (`RSS`) | Total Scan Time (`s`) | Findings | Uirapia Speedup |
| :--- | :--- | ---: | ---: | ---: | ---: | :--- |
| **Uirapia `v0.4.0` (Offline)** | **SAST + Secrets + SCA + IaC/MCP + Chains** | **17.73** | **158.9 MiB** *(63.5 med)* | **0.98 s** | 731 | **1.0x (reference)** |
| **Uirapia `v0.4.0` (+ OSV / SSVC)** | **All above + OSV, EPSS, KEV, Vulnrichment** | **17.73** | **160.0 MiB** *(61.3 med)* | **0.99 s** | 2,638 | **0.99x (`+0.01 s`)** |
| **Trivy `v0.77.0`** *(offline DB)* | SCA + Secrets + IaC *(no SAST)* | 169.12 *(+3.4 GiB DB)* | 421.0 MiB | 8.87 s | 1,242 | **9.0x faster** |
| **Gitleaks `v8.30.1`** | Secrets only | 20.94 | **128.9 MiB** | 9.40 s | 257 | **9.6x faster** |
| **TruffleHog `v3.101.0`** *(no-verify)* | Secrets only | 36.33 | 340.8 MiB | 12.07 s | 303 | **12.3x faster** |
| **OSV-Scanner `v2.8.1`** | SCA only (`OSV.dev`) | 60.02 | 8,710.1 MiB* | 114.89 s | 2,313 | **116.9x faster** |
| **OpenGrep `v2.2.0`** | SAST + IaC/Generic (`2,021` YAML rules) | 154.51 *(+8.7 MiB YAML)* | 1,291.2 MiB | 134.92 s | 4,777 | **137.3x faster** |
| *Horusec `v2.8.0` (v0.1.0 ref., archived)* | *Partial Regex + Leaks (no Docker)* | *21.0* | *290.8 MB* | *34.02 s* | *—* | *~34.6x vs v0.4.0* |

*\*`OSV-Scanner v2.8.1` spikes to `8,710.1 MiB` (`8.51 GiB`) consistently across all 3 runs on `prometheus` (`8,108–8,710 MiB`, Go call-analysis/transitive resolution); across the other 7 repos it uses `62.2–121.2 MiB`. `OpenGrep v2.2.0` emitted `431` partial-parsing/scan errors across the 8 repos; running the full `2,021`-rule clean `opengrep-rules` pack explains the jump from `37.18 s` (`v2.1.0` baseline subset) to `134.92 s`.*

### `v0.1.0` → `v0.4.0` Self-Evolution on the Exact Same 8 Flagship Repos

| Metric | `v0.1.0` (`39` rules) | `v0.4.0` (`58` rules) | Delta |
| :--- | ---: | ---: | :--- |
| **Offline total time (`8` repos)** | `1.29 s` | **`0.98 s`** | **`-24.0%` faster** |
| **`+OSV` total time (`8` repos)** | `1.49 s` | **`0.99 s`** | **`-33.6%` faster** *(+EPSS/KEV/SSVC/chains)* |
| **Peak RSS across 8 repos** | `164.0 MB` | **`158.9 MiB`** | **Lower peak RSS** |
| **Release binary size** | `17.5 MiB` | **`17.73 MiB`** | **`+0.23 MiB` for `+19` rules, OCI, Git, CSAF, AIBOM & SSVC** |

---

## 3. Per-Repository Latency & Peak Memory (`ms` / `MiB RSS`)

| Workload (Files) | Uirapia Offline | Uirapia (+OSV) | Trivy `v0.77` | Gitleaks `v8.30` | TruffleHog `v3.101` | OpenGrep `v2.2` | OSV-Scanner `v2.8` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`django`** (`5,530` py) | **152.4 ms** (`116.9`) | **127.9 ms** (`119.4`) | 660.5 ms (`224.8`) | 1,538.1 ms (`115.5`) | 1,681.4 ms (`340.3`) | 16,301.6 ms (`1,087.7`) | 11,713.2 ms (`62.2`) |
| **`nest`** (`2,110` ts/js) | **51.5 ms** (**`34.0`**) | **61.6 ms** (**`35.2`**) | 604.3 ms (`230.0`) | 388.8 ms (`92.6`) | 1,225.1 ms (`287.2`) | 10,095.8 ms (`922.4`) | 8,087.6 ms (`105.7`) |
| **`prometheus`** (`1,509` go/tsx) | **48.0 ms** (**`36.2`**) | **61.0 ms** (**`37.4`**) | 2,419.1 ms (`421.0`) | 1,176.2 ms (`106.3`) | 1,437.9 ms (`330.4`) | 9,859.5 ms (`1,210.8`) | 33,768.5 ms (`8,710.1`) |
| **`uv`** (`1,154` rs) | **165.8 ms** (`136.5`) | **169.5 ms** (`145.2`) | 699.5 ms (`239.5`) | 1,007.8 ms (`105.4`) | 1,467.4 ms (`321.0`) | 5,476.7 ms (`1,252.8`) | 25,896.3 ms (`121.2`) |
| **`spring-boot`** (`11,062` java) | **195.9 ms** (**`49.3`**) | **209.8 ms** (**`49.1`**) | 967.8 ms (`236.4`) | 2,139.7 ms (`109.2`) | 1,683.0 ms (`318.6`) | 38,007.1 ms (`1,061.3`) | 9,627.1 ms (`96.1`) |
| **`laravel`** (`2,993` php) | **174.1 ms** (`158.9`) | **160.3 ms** (`160.0`) | 585.4 ms (`230.2`) | 604.5 ms (`101.8`) | 1,372.3 ms (`323.9`) | 7,343.0 ms (`926.6`) | 2,039.3 ms (`65.8`) |
| **`curl`** (`4,150` c) | **97.4 ms** (**`68.2`**) | **94.7 ms** (**`66.0`**) | 618.6 ms (`216.9`) | 886.1 ms (`107.6`) | 1,461.7 ms (`313.2`) | 6,628.0 ms (`1,265.8`) | 17,888.1 ms (`68.7`) |
| **`mastodon`** (`9,189` rb/tsx) | **97.5 ms** (**`58.7`**) | **106.8 ms** (**`56.6`**) | 2,310.3 ms (`265.9`) | 1,663.5 ms (`128.8`) | 1,738.1 ms (`340.8`) | 41,210.2 ms (`1,291.2`) | 5,874.2 ms (`107.6`) |
| **`bitcoin`** (`2,731` cpp) | **518.0 ms** (`463.2`) | — | — | — | — | — | — |

- **`nest` & `prometheus` speedups vs `v0.1.0`:** `nest` dropped `429 ms` → **`51.5 ms`** (`8.3×` faster) and `prometheus` dropped `199 ms` → **`48.0 ms`** (`4.1×` faster).
- **`uv` note (`51 ms` → `165.8 ms`):** Driven by deep Tree-sitter Rust AST inspection for the two new `v0.4.0` Rust rules (`UIRAPIA-RS-002` TLS bypass and `UIRAPIA-RS-003` hardcoded crypto keys/nonces), still `4.2×` faster than Trivy and `33.0×` faster than OpenGrep.
- **`bitcoin` note:** `771 ms` (`v0.1.0`) → **`518.0 ms`** (`v0.4.0`, **`32.8%` faster**); `uirapia-sast` skips Qt XML locale files (`src/qt/locale/*.ts` starting with `<?xml` or `<!DOCTYPE TS`, see `crates/uirapia-sast/src/js.rs`) before TypeScript parsing. The `463.2 MiB` peak RSS recorded in `v0.4.0` (prior to `#418`'s bounded Rayon pool) reflects large C++ translation units across `2,731` files and multi-megabyte locale files passing through file I/O and secrets scanning.

### 3.1. Mega-Repository Scale Stress Test (`v0.2.0` vs `v0.4.0` vs `main / #418`)

| Repository | Release / Commit | Files Scanned (`v0.4.0`) | `v0.2.0` (`52` rules) | `v0.4.0` (`58` rules) | `main (#418)` *(post-`v0.4.0`)* | Findings (`v0.2.0` → `v0.4.0` / `main`) |
| :--- | :--- | ---: | :--- | :--- | :--- | :--- |
| **`PostgreSQL`** *(historical)* | `REL_12_0` / `ad1f288` | 5,499 | `192.2 ms` / `119.4 MiB` | **`236.7 ms` / `130.6 MiB`** | — | `2,300` → `2,375` |
| **`PostgreSQL`** *(recent)* | `REL_19_0` / `ae32e88` | 7,712 | `251.4 ms` / `141.4 MiB` | `288.3 ms` / `158.3 MiB` | **`301.1 ms` / `116.8 MiB`** | `2,091` → `2,166` |
| **`Kubernetes`** *(historical)* | `v1.22.0` / `c2b5237c` | 15,564 | `415.0 ms` / `246.3 MiB` | **`490.3 ms` / `275.3 MiB`** | — | `6,529` → `6,538` |
| **`Kubernetes`** *(recent)* | `HEAD` / `b63bb470` | 25,621 | `489.0 ms` / `336.4 MiB` | `575.4 ms` / `384.3 MiB` | **`580.8 ms` / `317.0 MiB`** | `12,215` → `12,229` |
| **`Linux Kernel`** *(historical)* | `v5.10` / `2c85ebc57` | 70,465 | `1.80 s` / `259.0 MiB` | **`2.02 s` / `316.2 MiB`** | — | `4,047` → `10,947` (`2.7×`) |
| **`Linux Kernel`** *(recent)* | `HEAD` / `b3b75d4f1` | 97,112 | `2.17 s` / `333.8 MiB` | `2.52 s` / `378.6 MiB` | **`2.93 s` / `263.7 MiB`** | `3,265` → `7,889` (`2.4×`) |

**Why RSS initially grew in `v0.4.0` and how `#418` dropped it below `350 MiB`:**
- `#252` closed C/C++ `assignment_expression` and `return_statement` sink blind spots (`UIRAPIA-CPP-001..004`), increasing Linux Kernel findings by **`2.4×–2.7×`** (`6,757` `CPP-001`, `787` `CPP-002`, `170` `CPP-003`, `96` `CPP-004` on `b3b75d4f1`). Every retained `Finding` in `v0.4.0` also carries `legacy_fingerprint`, `scope`, `ssvc_decision`, and `bod_26_04_sla` metadata (plus `UIRAPIA-K8S-005` holds `10,103` of `12,229` findings on `Kubernetes`).
- On the 32-vCPU host, `v0.4.0` also left Rayon's global thread pool uncapped (spawning 32 `glibc` malloc arenas and per-thread `Tree-sitter` buffers) alongside `512 KiB` per-pattern secret regex DFA caches and full-report JSON cloning on `--output`.
- **Post-`v0.4.0` fix (`#418`, `main`, `17.77 MiB` binary):** Bounding the default Rayon scan pool (`MAX_DEFAULT_SCAN_THREADS = 20`, overridable via `RAYON_NUM_THREADS`), lowering secret regex `dfa_size_limit` to `64 KiB`, switching to zero-clone finalization/in-place scrubbing, and streaming atomic file writes brought all three recent mega-repositories well below `350 MiB` with **bit-for-bit identical `--format json` `SHA-256` digests** (`-23.4%` vs same-machine baseline on `PostgreSQL REL_19_0` / `-26.2%` vs the `v0.4.0` column above, `-17.0%` / `-17.5%` on `Kubernetes HEAD`, and `-31.3%` / `-30.3%` on `Linux Kernel HEAD`). Historical snapshots (`REL_12_0`, `v1.22.0`, `v5.10`) were not re-measured in `#418` (`—`).

### 3.2. Streaming OCI Container Image Benchmarks (`uirapia image` vs `trivy image --input`)

Streaming `docker save` archives directly in memory with zero disk extraction keeps peak RSS **12×–24× lower than Trivy** even on a `407 MiB` multi-layer Debian Bookworm image:

| Archive | Size (`MiB`) | Layers | Pkgs | Uirapia Offline | Uirapia (`+OSV`) | Trivy `v0.77.0` (`--input`) |
| :--- | ---: | ---: | ---: | :--- | :--- | :--- |
| **`alpine:3.20`** (`.tar`) | 3.56 | 1 | 15 | **42.6 ms** / **`7.8 MiB`** (`1` f) | **44.4 ms** / **`7.7 MiB`** (`3` f) | 506.6 ms / `187.7 MiB` (`2` f) |
| **`alpine:3.20`** (`.tar.gz`) | 3.47 | 1 | 15 | **33.4 ms** / **`7.7 MiB`** (`1` f) | — | — |
| **`alpine:3.20`** (`.tar.zst`) | 3.48 | 1 | 15 | **31.0 ms** / **`8.3 MiB`** (`1` f) | — | — |
| **`alpine:3.20`** (`.skippable.tar.zst`*) | 3.48 | 1 | 15 | **32.6 ms** / **`8.6 MiB`** (`1` f) | — | — |
| **`python:3.13-slim`** (`.tar`) | 43.24 | 4 | 92 | **397.4 ms** / **`11.2 MiB`** (`2` f) | **415.5 ms** / **`11.2 MiB`** (`226` f) | 516.8 ms / `222.0 MiB` (`241` f) |
| **`node:24-slim`** (`.tar`) | 80.04 | 5 | 238 | 708.4 ms / **`12.2 MiB`** (`2` f) | 695.6 ms / **`12.2 MiB`** (`235` f) | **566.8 ms** / `238.2 MiB` (`242` f) |
| **`node:24-bookworm`** (`.tar`) | 407.00 | 8 | 566 | 3,237.1 ms / **`16.3 MiB`** (`2` f) | 3,285.1 ms / **`32.5 MiB`** (`3,809` f) | **849.8 ms** / `393.8 MiB` (`4,397` f) |

*\*Prepends an RFC 8878 skippable metadata frame (`0x184D2A50`) before the `.tar.zst` payload, verifying `zstd:chunked` / eStargz compatibility (`#362`) with exact package parity (`15` pkgs).*

**Honest speed-vs-RAM trade-off:** On large multi-layer tarballs (`node:24-bookworm`, `407 MiB`), `Trivy` is `3.8×` faster (`849.8 ms` vs `3.24 s`) while using **`24.2×` more RAM** (`393.8 MiB` vs `16.3 MiB` offline; `12.1×` more vs `32.5 MiB` with `3,809` `+OSV` findings).

> **`v0.5.0` OCI decoding update (`#476`):** Added bounded parallel multi-layer decoding (`SeekableOuterTarReader` + `FileExt::read_at`, up to `4` threads on seekable uncompressed `.tar` archives with shared `StreamBudget` and `Mutex<LayerMemoryBudget>`), reusable `64 KiB` drain buffers, tracked-only `touched_paths`, allocation-free path/extension fast paths, and `opt-level = 3` for `miniz_oxide`, `ruzstd`, and `sha2`. Measured on `postgres:18-alpine` (`118 MiB`, `8` layers, `53` packages, byte-identical JSON output): plain `.tar` improved `0.95 s -> 0.70 s` median (`-26.3%`, `14.8 MiB` Peak RSS), and RFC 8878 skippable-frame `.tar.zst` improved `0.96 s -> 0.77 s` median (`-19.8%`, `13.0 MiB` Peak RSS), with release binary `18.03 MiB` (`+64 KiB`).

### 3.3. Modern `v0.4.0` Workloads & Comparative Findings Caught

| Workload (Files) | Uirapia Offline | Uirapia (`+OSV`) | Trivy `v0.77` | Gitleaks `v8.30` | TruffleHog `v3.101` | OpenGrep `v2.2` | OSV-Scanner `v2.8` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`microservices-demo`** (`340` f: K8s, Helm, TF, Docker) | **11.6 ms** / `11.8 MiB` (`12` IaC) | **11.8 ms** / `12.2 MiB` (`13`: `12` IaC, `1` SCA*) | 1,813.0 ms / `397.1 MiB` (`350`: `349` miscfg, `1` vuln) | 310.4 ms / `90.4 MiB` (`0`) | 1,200.7 ms / `254.8 MiB` (`0`) | 2,701.6 ms / `1,029.3 MiB` (`264`) | 37,930.4 ms / `77.8 MiB` (`1`) |
| **`mcp-servers`** (`533` f: `.mcp.json`, `AGENTS.md`, TS/Py) | **40.9 ms** / `47.2 MiB` (`0`) | **39.8 ms** / `47.6 MiB` (`0`) | 556.8 ms / `210.0 MiB` (`11` Docker) | 396.3 ms / `100.7 MiB` (`5` tests) | 1,316.8 ms / `304.3 MiB` (`13`) | 8,080.1 ms / `1,055.8 MiB` (`688`) | 1,266.2 ms / `62.4 MiB` (`0`) |
| **`elysia`** (`295` f: `bun.lock` + TS) | **40.4 ms** / `33.4 MiB` (`5` SAST) | **42.9 ms** / `33.7 MiB` (`100`: `5` SAST, **`95` SCA***) | 506.8 ms / `191.8 MiB` (`8` vulns) | 1,645.5 ms / `91.4 MiB` (`0`) | 1,223.3 ms / `263.3 MiB` (`2`) | 3,932.5 ms / `1,013.7 MiB` (`86`) | 1,803.3 ms / `64.6 MiB` (`52`) |
| **`hono`** (`554` f: `pnpm-lock.yaml` + TS) | **55.6 ms** / `48.5 MiB` (`2` SAST) | **59.1 ms** / `49.4 MiB` (`161`: `2` SAST, **`159` SCA***) | 550.3 ms / `216.4 MiB` (`68` vulns) | 364.1 ms / `95.4 MiB` (`55`) | 1,252.6 ms / `298.0 MiB` (`0`) | 8,713.6 ms / `1,178.5 MiB` (`969`) | 3,666.2 ms / `74.8 MiB` (`159`) |

- **`bun.lock` (`elysia`):** Uirapia detects **`95` CVEs** (`15` reachable, `80` unreachable = **`-84.2%`**) in `42.9 ms`, versus `52` in `OSV-Scanner` (`1,803.3 ms`) and `8` in `Trivy` (`506.8 ms`).
- **`pnpm-lock.yaml` (`hono`):** Uirapia matches `OSV-Scanner`'s exact **`159` CVEs** in **`59.1 ms` vs `3,666.2 ms` (`62.0×` faster)** while filtering `85` unreachable alerts (`-53.5%`) and flagging **`2` `CISA KEV`** hits.
- **`microservices-demo` & `mcp-servers` trade-off:** `Trivy` and `OpenGrep` emit substantially more alerts on `microservices-demo` (`349` misconfigs including CIS hardening checks; `264` style/best-practice/GKE checks) and `mcp-servers` (`11` Dockerfile `DS-0005`/`DS-0026`/`DS-0029` notices; `5` `generic-api-key` hits in `__tests__/` by Gitleaks), whereas Uirapia stays focused on high-signal structural/security violations (`12` `UIRAPIA-K8S-005` RBAC/workload findings; `0` clean-test false positives on `mcp-servers`).

---

## 4. Detection Precision, False Positives & Reachability

### 4.1. Paired Ground-Truth Corpus (`testdata/corpus`, `58/58` Rules, `23` Manifests)

![Paired Ground-Truth Corpus Detection and False-Positive Comparison](../assets/benchmark-corpus-detection.svg)

The staged corpus materializes `20` filesystem suites, runtime-assembled `PEM` keys, `Cargo.lock` fixtures, and `4` minimal valid OCI `.tar` archives (`28` unsafe files, `29` clean false-positive trap files, `121` exact expected tuples):

| Domain (Unsafe / Clean Files) | Uirapia `v0.4.0` | OpenGrep `v2.2.0` | Trivy `v0.77.0` | Gitleaks `v8.30.1` | TruffleHog `v3.101.0` | OSV-Scanner `v2.8.1` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **SAST — 8 Languages** (`9` / `9`) | **9 / 9** (`0` FP) | 8 / 9 (`4` FP) | 0 / 9 (`0` FP) | 0 / 9 (`0` FP) | 0 / 9 (`0` FP) | 0 / 9 (`0` FP) |
| **Secrets + PEM** (`4` / `4`) | **4 / 4** (`0` FP) | **4 / 4** (`1` FP) | 2 / 4 (`0` FP) | **4 / 4** (`0` FP) | 0 / 4* (`0` FP) | 0 / 4 (`0` FP) |
| **SCA — `Cargo.lock`** (`1` / `2`) | **1 / 1** (`0` FP) | 0 / 1 (`0` FP) | **1 / 1** (`1`*) | 0 / 1 (`0` FP) | 0 / 1 (`0` FP) | 0 / 1* (`0` FP) |
| **IaC / CI / Agentic / OCI** (`14` / `14`) | **14 / 14** (`0` FP) | 5 / 14 (`3` FP*) | 3 / 14 (`3` FP*) | 0 / 14 (`0` FP) | 0 / 14 (`0` FP) | 0 / 14 (`0` FP) |
| **Total Unsafe Detected** (`28`) | **28 / 28 (`100.0%`)** | 17 / 28 (`60.7%`) | 6 / 28 (`21.4%`) | 4 / 28 (`14.3%`) | 0 / 28 (`0.0%`) | 0 / 28 (`0.0%`) |
| **Clean Trap Files Flagged** (`29`) | **0 / 29 (`0`)** | 8 / 29 (`20` alerts) | 4 / 29 (`24` alerts) | **0 / 29 (`0`)** | **0 / 29 (`0`)** | **0 / 29 (`0`)** |
| **File-Level Precision** | **100.0%** | 68.0% | 60.0% | 100.0% | N/A | N/A |
| **Wall Time / Max RSS** | **8.2 ms** / **15.6 MiB** | 1,105.5 ms / 683.2 MiB | 543.9 ms / 210.1 MiB | 251.1 ms / 70.4 MiB | 1,155.0 ms / 215.2 MiB | 45.4 ms / 53.9 MiB |

*Honest footnotes:*
- **Uirapia `v0.4.0`:** Hit **`121 / 121` exact `(path, rule_id, line, column)` tuples** with `0` alerts on all `29` clean files (including `2/2` unsafe / `0/2` clean OCI `.tar` archives).
- **OpenGrep `v2.2.0`:** Missed C/C++ (`0/1`), SCA, Helm, Sumex, `SKILL.md`, and OCI; its single match on `claude_desktop_config.json` is `ai.generic.detect-generic-ai-anthprop` (AI-usage detection, not a security rule). Clean-file alerts include best-practice hardening recommendations (`writable-filesystem-container`, `dockerfile-source-not-pinned`, `aws-rds-multiaz-not-enabled`).
- **Trivy `v0.77.0`:** Its `safe/Cargo.lock` hit reports `3` real 2026 advisories on `openssl 0.10.78` (`CVE-2026-42327`, `CVE-2026-44662`, `CVE-2026-45784`) present in Trivy's `2026-12-28` DB, while `safe/Dockerfile`, `safe_workloads_and_rbac.yaml`, and `safe_main.tf` triggered `DS-0026`, `KSV-*`, and `AWS-*` best-practice hardening rules. Minimal config-only OCI `.tar` archives produced `0` Trivy findings (Trivy inspects layer packages/files rather than `config.Env`/`config.User` posture alone).
- **TruffleHog `v3.101.0`:** Reported `0/4` on synthetic/example corpus secrets due to its detector filters against known-dummy tokens and synthetic PEM keys (it reported `303` hits on the 8 real flagship repos above).
- **OSV-Scanner `v2.8.1`:** Extracted `0` packages from both `safe/Cargo.lock` and `unsafe/Cargo.lock` because the synthetic minimal fixtures carry an `# SPDX-License-Identifier` header without full crate checksums.

#### Corpus Precision Evolution (`v0.1.0` – `v0.4.0`)

| Release | Built-in Rules | Corpus Scope | True Positives | False Positives | Latency / Max RSS |
| :--- | ---: | :--- | ---: | ---: | :--- |
| **`v0.1.0`** | `39` | Initial paired suite | `27/27` (`100.0%`) | `0` | `3.5 ms` / `11.7 MB` |
| **`v0.2.0`** | `52` | `33` files | `45/45` (`100.0%`) | `0` | `< 6 ms` / `14.0 MB` |
| **`v0.3.0`** | `56` | `50` files | `76/76` (`100.0%`) | `0` | `4.4 ms` / `14.8 MiB` |
| **`v0.4.0`** | `58` | `58` fixtures / `23` manifests (`58/58` rule coverage) | **`121/121` (`100.0%`)**\* | **`0`** | **`8.2 ms` / `15.6 MiB`** |

*\*`v0.4.0` staged breakdown: `112` static filesystem + `1` assembled `Cargo.lock` + `1` assembled PEM + `7` OCI config (wrapped into minimal `.tar` archives).*

### 4.2. SCA Workspace Import Reachability + `SSVC v2.1` / `BOD 26-04` Funnel

![SCA Source Reachability Noise Reduction Chart](../assets/benchmark-sca-reachability.svg)

Across the **same 5 flagship lockfile repos** used in the `v0.1.0` study, ecosystem-isolated reachability (`#255`) improved transitive noise reduction from **`-72.5%` → `-80.0%`** (`1,834` synced OSV hits → `366` reachable, `1,468` filtered):

| Repository | Total Synced SCA | `reachable: true` | `reachable: false` | Noise Reduction | `CISA KEV` | `SSVC v2.1` (`Act` / `Attend` / `Track*` / `Track`) |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **`spring-boot v4.0.1`** (`Gradle` + `npm`) | 135 | **10** | 125 | **-92.6%** | 0 | `0` / `0` / `0` / `135` |
| **`uv 0.9.21`** (`Cargo` + `PyPI`) | 328 | **43** | 285 | **-86.9%** | 0 | `0` / `1` / `0` / `327` |
| **`nest v11.1.11`** (`npm`) | 458 | **69** | 389 | **-84.9%** | 0 | `0` / `3` / `4` / `451` |
| **`prometheus v3.8.1`** (`Go` + `npm`) | 550 | **110** | 440 | **-80.0%** | **1** | **`1`** / `2` / `2` / `545` |
| **`mastodon v4.5.3`** (`RubyGems`) | 363 | **134** | 229 | **-63.1%** | **1** | **`1`** / `3` / `6` / `353` |
| **5-Repo Baseline Total** | **1,834** | **366** | **1,468** | **-80.0%** | **2** | **`2` / `9` / `12` / `1,811`** |
| **`laravel v12.44.0`** (`Composer` + `npm`) | 49 | **11** | 38 | **-77.6%** | **1** | **`1`** / `1` / `0` / `47` |
| **`curl 8.17.0`** (`C/C++` / lockfiles) | 39 | **39** | 0 | `0.0%` | 0 | `0` / `0` / `0` / `39` |
| **`elysia 1.4.34`** (`bun.lock`) | 95 | **15** | 80 | **-84.2%** | 0 | `0` / `0` / `4` / `91` |
| **`hono v5.0.6`** (`pnpm-lock.yaml`) | 159 | **74** | 85 | **-53.5%** | **2** | `0` / `0` / `2` / `157` |
| **`microservices-demo v0.10.8`** | 1 | **0** | 1 | **-100.0%** | 0 | `0` / `0` / `0` / `1` |
| **11-Repo Combined Total** *(incl. `django`, `mcp-servers`)* | **2,177** | **505** | **1,672** | **-76.8%** | **5** | **`3` / `10` / `18` / `2,146`** |

Out of **`2,177`** total synced vulnerability alerts across 11 production repositories, deterministic `SSVC v2.1` + `BOD 26-04` triage elevates just **`3` `Act`** and **`10` `Attend`** findings (`0.6%` of total volume) for immediate SLA remediation, with `18` `Track*` watch-list items.

---

## 5. `v0.4.0` Capability Micro-Benchmarks

### 5.1. Cold-Start & Incremental PR `--diff` Budgets

| Measurement | Runs | Median Wall Time | Max RSS | Budget | Status |
| :--- | ---: | ---: | ---: | :--- | :--- |
| **`uirapia --version`** *(cold start)* | 10 | **`1.06 ms`** | `4.2 MiB` | `< 20 ms` | **18.9× under budget** |
| **`uirapia scan . --diff HEAD~1`** *(on `uirapia` repo)* | 5 | **`17.76 ms`** | `11.5 MiB` | `< 300 ms` | **16.9× under budget** |

### 5.2. Streaming `--git-history` (`250` Commits Max) vs Gitleaks & TruffleHog

| Repository (Commits Scanned) | Uirapia `--git-history=always` *(full scan + history)* | Gitleaks `git` | TruffleHog `git` *(no-verify)* |
| :--- | ---: | ---: | ---: |
| **`uirapia`** (`198` commits) | **`234.0 ms`** / `96.7 MiB` (`0` secrets) | `401.9 ms` / **`91.1 MiB`** (`22` hits) | `1,744.8 ms` / `326.4 MiB` (`10` hits) |
| **`curl-git-250`** (`250` commits) | **`270.9 ms`** / **`66.2 MiB`** (`48` total) | `956.7 ms` / `106.7 MiB` (`11` hits) | `1,506.7 ms` / `265.8 MiB` (`1` hit) |

Uirapia scans both the working tree and commit diffs in **`1.7×–3.5×` less time than Gitleaks** and **`5.6×–7.5×` less time (and `3.4×–4.0×` less RAM) than TruffleHog**.

### 5.3. `CycloneDX 1.6` SBOM + `AIBOM` + `OmniBOR` vs Syft & Trivy

| Repository | Uirapia `sbom` *(AIBOM + OmniBOR)* | Uirapia `sbom --no-aibom` | Trivy `fs --format cyclonedx` | Syft `v1.58.0` |
| :--- | :--- | :--- | :--- | :--- |
| **`mcp-servers`** (`v2.10.0`) | **`14.6 ms` / `9.8 MiB`** (`467` comps, `1` redacted MCP svc, `551` OmniBOR refs) | **`12.6 ms` / `9.4 MiB`** (`454` comps) | `68.3 ms` / `115.2 MiB` (`209` comps) | `1,090.9 ms` / `207.1 MiB` (`307` comps) |
| **`microservices-demo`** (`v0.10.8`) | **`15.4 ms` / `10.0 MiB`** (`359` comps, `692` OmniBOR refs) | **`10.4 ms` / `9.8 MiB`** (`359` comps) | `604.4 ms` / `244.3 MiB` (`702` comps) | `1,605.9 ms` / `301.5 MiB` (`826` comps) |

Enabling `AIBOM` + `OmniBOR` adds only **`2.0–4.9 ms`** and `< 0.5 MiB` RAM, generating SBOMs **`4.7×–39.3×` faster than Trivy** and **`74.7×–104.5×` faster (with `21×–30×` less RAM) than Syft**.

### 5.4. Custom YAML `--rules` `O(F + R)` Scaling & Attack-Chain Overhead

| Workload | `R = 0` YAML | `R = 10` YAML | `R = 50` YAML | `R = 100` YAML | Marginal Cost |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **`uv`** (`1,154` files) | `153.4 ms` / `139.3 MiB` | `170.4 ms` / `137.8 MiB` | `225.0 ms` / `138.8 MiB` | `292.8 ms` / `143.8 MiB` | **`~1.4 ms/rule`, flat RSS** |
| **`django`** (`5,530` files) | `129.4 ms` / `119.8 MiB` | `155.3 ms` / `120.2 MiB` | `203.2 ms` / `119.4 MiB` | `275.9 ms` / `119.6 MiB` | **`~1.5 ms/rule`, flat RSS** |

- **Attack-Chain Correlation (`UIRAPIA-CHAIN-001..005`):** On `django` (`2` correlated attack chains), default `145.1 ms` vs `--no-chains` `137.7 ms` (**`+7.4 ms`**, within normal run-to-run variance); on `microservices-demo` (`0` chains), default `8.6 ms` vs `--no-chains` `10.0 ms` (negligible).

---

## 6. Honest Capability Matrix & Trade-Offs

| Capability | Uirapia `v0.4.0` | OpenGrep `v2.2.0` | Trivy `v0.77.0` | OSV-Scanner `v2.8.1` | TruffleHog `v3.101.0` | Syft `v1.58.0` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Permissive License (`Apache-2.0` / `MIT`)** | Yes (`Apache-2.0`) | No (`LGPL-2.1`) | Yes (`Apache-2.0`) | Yes (`Apache-2.0`) | No (`AGPL-3.0`) | Yes (`Apache-2.0`) |
| **Compact Zero-Docker Single Binary** | **`17.73 MiB`** | `154.5 MiB` + rules | `169.1 MiB` + `3.4 GiB` DB | `60.0 MiB` | `36.3 MiB` | `88.6 MiB` |
| **AST SAST Across 9 Ecosystems (11 Grammars)** | Built-in (`29` rules) + YAML packs ([ADR 0011](../adr/0011-declarative-yaml-custom-sast-rules.md)) | Built-in (`>2,000` YAML rules) | None | None | None | None |
| **Workspace Import Reachability SCA + SSVC** | **Built-in (`16` formats incl. `bun.lock`, `EPSS`/`KEV`/`Vulnrichment`, `SSVC v2.1`/`BOD 26-04`)** | Commercial only | None | Experimental / Go call-analysis | None | None |
| **Deterministic Attack-Chain Correlation** | **Built-in (`UIRAPIA-CHAIN-001..005`, [ADR 0018](../adr/0018-deterministic-multi-domain-attack-chain-correlation.md))** | None | None | None | None | None |
| **AI Agent (`mcp.json` / `opencode.json*` / `SKILL.md` / Sumex)** | **Built-in (`MCP-001..003`, `SUMEX-001..004`, JSONC)** | Generic AI detection only | None | None | None | None |
| **Embedded `MCP` + UTF-16 `LSP` Servers** | **Built-in (`9` MCP tools + UTF-16 LSP)** | Partial LSP | Separate plugin | None | None | None |
| **Cross-File / Inter-procedural Taint** | Intraprocedural (`v0.3.0`–`v0.4.0`) | Commercial Pro | N/A | N/A | N/A | N/A |
| **OCI Container Image Inspection** | **Built-in streaming (`.tar`/`.gz`/`.zst`/skippable, `16–32 MiB` RSS)** | None | **Market leader** *(faster on huge tars)* | Experimental | None | **Strong SBOM** |
| **Live Cloud CSPM / Cluster Audit** | `SHA-256` plugin host (`uirapia plugin`, [ADR 0009](../adr/0009-zero-trust-subprocess-plugin-dispatcher.md)) | None | **Market leader** | None | None | None |
| **Terraform / Kubernetes / Helm / Sumex IaC** | Built-in (`K8S-001..005`, `TF-001..005`, `SUMEX-001..004`) | Yes | **Market leader** | None | None | None |
| **Git History Secret Scanning** | **Built-in streaming (`--git-history[=auto]`)** | Partial | Built-in | None | **Market leader** *(live verify)* | None |
| **CycloneDX 1.6 SBOM/AIBOM, OmniBOR & Multi-Source VEX** | **Built-in (`CycloneDX 1.6` AIBOM + `OmniBOR`, `OASIS CSAF 2.0`, `OpenVEX v0.2.0`)** | None | Built-in (`CycloneDX`/`SPDX` + `OpenVEX`) | SPDX / CycloneDX | None | **Market leader** *(broad ecosystem)* |
