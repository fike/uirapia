# ADR 0003: Compact Core Binary and Modular Plugin Architecture (`v0.2+`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

- **Status:** Accepted
- **Date:** 2026-12-06
- **License:** Apache-2.0

## Context

Benchmarking Uirapia (`~16–20 MiB`) against monolithic scanners such as Trivy (`169.1 MiB` binary + `~700 MB` local DB) and OpenGrep (`154.2 MiB`) highlighted why all-in-one security CLIs eventually bloat:
- Embedding live cloud-provider SDKs (`AWS`, `Azure`, `GCP`), Kubernetes `client-go`, VM disk drivers, and `OPA/Rego` runtimes into a single statically linked binary adds `120+ MiB` of code even for users who only run local repository scans.
- Conversely, lightweight artifact parsers—such as OCI container tar/zstd layers (`tar` + `ruzstd`, `~0.8 MiB`) and static `Terraform` HCL / `Kubernetes` YAML (`tree-sitter-hcl` / `hcl-rs` + pure-Rust YAML, `~0.6 MiB`)—have negligible binary impact in Rust.

We want Uirapia to expand into container image scanning, static cloud IaC (`Terraform`/`Kubernetes`), custom organization rules, and optional live Cloud/CSPM integrations **without ever sacrificing its `< 20 MiB` core footprint, `#![forbid(unsafe_code)]` guarantee, or static `musl` portability**.

## Considered Alternatives

1. **Monolithic static embedding of Cloud SDKs (Trivy model):** Simple distribution for cloud CSPM, but penalizes every developer, editor LSP session, and CI container with `150+ MiB` binaries. Rejected.
2. **Native shared-library plugins (`dlopen` / `.so` / `.dll` via `libloading`):** Requires `unsafe` FFI, suffers from Rust ABI instability across compiler versions, breaks static `musl` builds, and introduces shared-object hijacking risks. Rejected.
3. **Hybrid Core + Isolated Subprocess Plugins (Terraform Provider / Cargo model) + Sandboxed `.wasm`/YAML Rules:** Keeps lightweight static artifact analyzers in core while isolating heavy live-cloud SDKs in on-demand signed subprocesses speaking JSON/SARIF over `stdio`. Selected.

## Decision

1. **Keep Fast Static Artifact Scanners in Core (`< 20 MiB` budget with `strip` + `thin LTO`):**
   - Future OCI/Docker container image scanning (`tar` + `ruzstd` + `apk`/`dpkg`/app lockfiles + registry `credHelpers` from `~/.docker/config.json`) and static `Terraform`/`Kubernetes` AST checks belong in core crates because they require `< 1.5 MiB` combined and enable cross-layer source-to-image reachability.
2. **Isolate Heavy Cloud/Cluster SDKs as Signed Subprocess Plugins (`uirapia-<plugin>`):**
   - Live cloud posture (`aws`, `gcp`, `azure`), live `kube-apiserver` cluster audits, and VM disk inspectors will be distributed as independent, cryptographically verified (`SHA-256` / Sigstore) binaries invoked on demand over `stdio` JSON-RPC / SARIF—mirroring `cargo-<subcommand>` and Terraform providers.
3. **Sandboxed Custom Policy Packs (`.yaml` Tree-sitter queries & pure-Rust `wasmi` `.wasm`):**
   - User-defined rules will use declarative `Tree-sitter` S-expression YAML packs first, with optional zero-trust `.wasm` policies evaluated via a pure-Rust interpreter (`wasmi`, `~400 KB`, zero host filesystem/network capabilities) rather than embedding a `45 MiB` `OPA/Rego` runtime.

## Consequences

- **Positive:** Preserves `#![forbid(unsafe_code)]`, static `musl` builds, sub-500 ms local/agent latency, and a `< 20 MiB` core binary while providing a clear, extensible path to full DevSecOps and cloud coverage.
