# ADR 0006: Native CycloneDX 1.6 SBOM and OpenVEX v0.2.0 Emission

<!-- SPDX-License-Identifier: Apache-2.0 -->

- **Status:** Accepted
- **Date:** 2026-12-09
- **License:** Apache-2.0

## Context

`ADR 0001` committed Uirapia to emitting standards-based **CycloneDX** and **OpenVEX** alongside **SARIF 2.1.0** inside the single static Rust binary, without requiring external containers (`Syft` / `Trivy`) or heavyweight XML/JSON-LD third-party crates. At the same time, Uirapia's Phase 2 memory architecture deliberately avoids retaining every parsed lockfile dependency in memory during ordinary `text` / `json` / `sarif` scans unless requested.

Modern DevSecOps workflows also need **bidirectional OpenVEX**: emitting machine-readable VEX statements backed by Uirapia's import-reachability engine (`not_affected` with `vulnerable_code_not_in_execute_path` vs. `affected`), and feeding OpenVEX v0.2.0 documents directly back into `uirapia scan --baseline`.

## Considered Alternatives

1. **Pull external `cyclonedx-bom`, `chrono`, and `uuid` crates:**
   - *Pros:* Pre-generated schema structs.
   - *Cons:* Adds dozens of transitive dependencies and license-audit surface (`Cargo.lock` growth) when Uirapia already embeds `serde` + `serde_json` and SHA-256 (`sha2`) in `uirapia-core`.
2. **Always collect full lockfile dependency inventories on every `uirapia scan`:**
   - *Pros:* Simpler flag plumbing.
   - *Cons:* Allocates thousands of component structs and PURL strings even when the user only requested `text`, `json`, or `sarif` output.

## Decision

Implement **zero-new-dependency native CycloneDX 1.6 JSON and OpenVEX v0.2.0 JSON-LD** across four clean crate boundaries:

1. **Shared Domain & Bidirectional Baseline (`crates/uirapia-core`):**
   - Add `SbomComponent`, `SbomVulnerability`, `SbomReport`, RFC 3339 UTC timestamp formatting (`SystemTime` + `civil_from_days`), and `build_purl(...)` supporting all 9 ecosystems / 12 lockfile formats with control/BiDi sanitization and percent-encoding.
   - Extend `Baseline::load` to transparently accept **both** classic Uirapia `.uirapia-baseline.json` (`entries`) **and** standard OpenVEX v0.2.0 JSON-LD (`statements`), matching by embedded `uirapia fingerprint:` or `(vulnerability.name, product PURL)` for suppressing statuses (`not_affected`, `fixed`, `under_investigation`) while keeping `affected` active.
2. **Opt-In Inventory & `O(L)` Lockfile Fast Path (`crates/uirapia-sca`):**
   - Add `ScaWatchBuilder::new_with_inventory(..., collect_inventory)` and `ScaWatchPlan::finish_with_sbom()` so standard scans (`collect_inventory == false`) retain **zero** extra SBOM heap allocations.
   - Add `collect_lockfile_components(&[ScannedFile])` so `uirapia sbom` without `--with-vex` reads only lockfiles in `O(L)` time without running SAST, Secrets, or IaC engines.
3. **Strict Schema Serializers (`crates/uirapia-sarif`):**
   - `cyclonedx.rs`: Generates CycloneDX `1.6` JSON (`bomFormat: "CycloneDX"`, `specVersion: "1.6"`, deterministic RFC 4122 `urn:uuid:...`, `metadata`, `components`, `dependencies`, and optional VEX `vulnerabilities[].analysis` mapping unreachable CVEs to `state: "not_affected"` / `justification: "code_not_reachable"`).
   - `openvex.rs`: Generates OpenVEX `v0.2.0` JSON-LD (`@context: "https://openvex.dev/ns/v0.2.0"`, deterministic `@id`, `statements[]`) mapping unreachable CVEs to `not_affected` (`vulnerable_code_not_in_execute_path`) and reachable CVEs to `affected`, while honoring `.uirapia-baseline.json` overrides.
4. **CLI & MCP Surfaces (`crates/uirapia-cli`, `crates/uirapia-mcp`):**
   - Add `uirapia sbom [PATH] [--format cyclonedx|openvex] [--with-vex] [--output <FILE>]`, extend `uirapia scan --format <text|json|sarif|cyclonedx|openvex>`, and expose confined `uirapia_sbom` in `uirapia mcp`.

## Consequences

- **Positive:**
  - **Zero new external crates** (`Cargo.lock` dependency graph stays unchanged, 100% Apache-2.0/MIT).
  - **Zero overhead** on standard `text`/`json`/`sarif` scans, plus millisecond `O(L)` SBOM inventory generation via `uirapia sbom`.
  - **Closed-loop OpenVEX triage:** Teams and CI pipelines can emit `openvex` from `uirapia scan` / `uirapia sbom --with-vex`, review/edit statements, and pass the same OpenVEX file back into `--baseline`.
- **Trade-offs / Risks:**
  - Single-pass lockfile parsing produces a flat dependency graph rooted at the workspace application component rather than full transitive parent-child edges for every lockfile format; deferred to a future enhancement if needed.
- **Security & License Impact:**
  - All untrusted lockfile strings embedded into PURLs or JSON-LD statements are sanitized (`sanitize_snippet`) and percent-encoded; `uirapia_sbom` MCP calls enforce strict `allowed_root` canonical path confinement. Zero `unsafe` code; 100% `Apache-2.0`.
