<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR 0016: Multi-Source OASIS CSAF 2.0 (`csaf_vex`) Ingestion and Vendor VEX Precedence

- **Status:** Accepted
- **Date:** 2026-12-26
- **Deciders:** Uirapia maintainers
- **License:** Apache-2.0

## Context

Per [Issue #24](https://github.com/fike/uirapia/issues/24), Uirapia currently consumes local `.uirapia-baseline.json` files and `OpenVEX v0.2.0` JSON-LD documents ([ADR 0006](./0006-native-cyclonedx-sbom-and-openvex.md), [ADR 0010](./0010-agentic-mcp-triage-and-advisory-telemetry.md)). However, container image scans (`uirapia image`) and OS distribution packages (`apk`, `deb`, `rpm`) rely heavily on upstream vendor **OASIS CSAF 2.0** (`csaf_vex` profile) advisories (Red Hat, Debian, Ubuntu, Alpine, SUSE, and hardware/OS PSIRTs), as well as external `CycloneDX 1.6` VEX bundles.

To answer *"Is this CVE actually relevant in my environment?"* accurately (aligned with EU Cyber Resilience Act and CERT.br 2026 guidance), Uirapia needs multi-source VEX ingestion with deterministic precedence, explicit provenance, bounded memory on large vendor feeds, and strict fail-closed validation.

Constraints:

- **Zero New Third-Party Cargo Crates:** Reuse existing `serde_json` and `uirapia-core` (plus existing workspace `[dev-dependencies]` `proptest` and `tempfile` in `uirapia-sarif`; `deny.toml` unchanged) to stay well under the `< 20 MiB` release binary budget.
- **Hostile Input Safety:** Bound file sizes, JSON nesting depth, `product_tree.branches` depth/node counts, relationship expansion hops, directory traversal depth/file counts, and reject symlinks and unidentifiable products.
- **Fail-Safe Conflict Resolution:** Intra-document CSAF conflicts and unrecognized statuses must never silently suppress an affected vulnerability.

## Considered Alternatives

1. **Option A — Flat Baseline Merge:** Flatten all external `OpenVEX`, `CycloneDX VEX`, and `CSAF 2.0` statements into one `Baseline`. **Rejected:** Loses source authority tiers, strips provenance metadata (`vendor_csaf` vs `local_openvex` vs `ast_unreachable`), and makes `--ignore-vendor-vex` impossible.
2. **Option B — External CSAF Parsing Crate:** Pull in a third-party CSAF/CPE crate. **Rejected:** Expands supply-chain surface, binary footprint, and dependency license review for a focused `csaf_vex` subset already cleanly representable over `serde_json`.
3. **Option C — Bounded `#![forbid(unsafe_code)]` CSAF 2.0 + CycloneDX VEX + OpenVEX Loader in `uirapia-sarif` Feeding `uirapia-core::VexPolicy`:** Zero new dependencies, iterative non-recursive tree walks, scoped filtering dropping unrelated vendor product trees immediately after validation, explicit authority ordering, and full SARIF 2.1.0 `suppressions[]` + provenance emission. **Selected.**

## Decision

1. **Core Provenance, CPE 2.3 & Scoped Matching (`uirapia-core`):**
   - Extend `Finding` with optional `vex_provenance: Option<String>` (backward-compatible serde default).
   - Add `ParsedCpe` and `parse_cpe23(raw)` in `uirapia-core::purl`: splits on unescaped `:`, validates `6..=13` fields, `cpe:2.3`, part `"a" | "o"`, unescapes `\x`, strips control/BiDi characters, lowercases, and **fails closed** (`None`) on empty or wildcard (`*` / `-`) `vendor`, `product`, or `version`.
   - Extend `OpenVexRule` with `cpe_vendor: Option<String>` and `OpenVexRule::from_cpe(...)`. CPE rules match package name (normalized) and version (exact or leading-`v`/`V`-stripped) only when OS distro isolation matches (`debian` → `deb`/`debian`, `ubuntu`/`canonical` → `ubuntu`, `alpine` → `apk`/`alpine`, `redhat`/`red_hat` → `rpm`/`redhat`, `suse`/`opensuse` → `rpm`/namespace containing `suse`); findings lacking `purl` fail closed.
   - Add `VexAuthority::provenance_label(self)` (`"local_openvex"`, `"vendor_csaf"`, `"external_openvex"`, `"ast_unreachable"`), `VexAuthority::is_external_vendor(self)`, `SuppressedFinding { finding, decision }`, `VexPolicy::without_vendor_vex`, and `VexPolicy::filter_findings_detailed`.

2. **Bounded OASIS CSAF 2.0 (`csaf_vex`) Parser (`uirapia-sarif::csaf`):**
   - Run linear byte-level `check_json_nesting_depth(raw, MAX_VEX_JSON_DEPTH)` (`64`) before `serde_json::from_str`.
   - Strictly require `document.csaf_version == "2.0"` and `document.category == "csaf_vex"`.
   - Iteratively walk `product_tree` (`full_product_names[]`, `branches[]`, `product_groups[]`, `relationships[]` inheriting `product_reference` identifiers up to `MAX_CSAF_RELATIONSHIP_HOPS = 8`, cycle-safe).
   - Parse `vulnerabilities[]` (`cve` + `ids[].text`), `flags[]`, `threats[]` (`category == "impact"`), and `product_status`.
   - **Fail-safe intra-document conflict ordering:** Emit status buckets in increasing-risk order (`known_not_affected` → `"not_affected"`, `fixed` → `"fixed"`, `under_investigation` → `"under_investigation"`, `known_affected` → `"affected"`). Because `VexResolver` resolves same-layer rules last-wins, `affected` and `under_investigation` always override conflicting `not_affected`/`fixed` claims inside the same CSAF document.
   - Unidentifiable products (no valid `pkg:` PURL and no concrete CPE 2.3) fail closed and emit zero suppression rules.
   - **`VexTargetScope` memory bounding:** Drop unrelated vendor product-tree vulnerabilities immediately after schema validation when active scan findings/SBOM targets are provided.

3. **Multi-Source Discovery & Auto-Detection (`uirapia-sarif::vex_loader`):**
   - `DetectedVexFormat`: `CsafVex` (`VendorCsaf`), `CycloneDxVex` (`ExternalOpenVex`), `OpenVex` (`ExternalOpenVex`).
   - `discover_vex_files` walks `--vex <FILE_OR_DIR>` iteratively without recursion, rejects symlinks on root and descendants, enforces caps, collects sorted `.json` files inside directories, and fails loudly on missing paths or empty directories.
   - `load_vex_files_into_policy` reads each file via `read_bounded_regular_file(path, MAX_BASELINE_BYTES, true)` and validates every document fail-closed even when `--ignore-vendor-vex` is set.

4. **Deterministic Precedence & Strict Policy Flag:**
   - Authority order: **`Local` (`local_openvex`) > `VendorCsaf` (`vendor_csaf`) > `ExternalOpenVex` (`external_openvex`) > `AstUnreachable` (`ast_unreachable`)**.
   - `AstUnreachable` annotates active findings (`reachable == Some(false)`) with `vex_provenance: "ast_unreachable"` when no higher-authority VEX matched; it never auto-suppresses findings.
   - `--ignore-vendor-vex` skips `VendorCsaf` and `ExternalOpenVex` layers while preserving validation of `--vex` inputs, local `--baseline` (`Local`), and `ast_unreachable` provenance.

5. **CLI, SARIF 2.1.0, MCP & Agent Pack Surface:**
   - Add repeatable `--vex <FILE_OR_DIR>` and `--ignore-vendor-vex` to `uirapia scan` and `uirapia image`.
   - Emit OASIS SARIF 2.1.0 `suppressions[]` (`kind: "external"`, `status: "accepted"`, sanitized `justification`, `properties.{vex_status, vex_provenance, vex_justification}`) via `findings_to_sarif_with_suppressions` and round-trip `properties.vex_provenance`.
   - Preserve `[vex: <status>]` CLI text badges unchanged for backward compatibility.
   - Add `vex_paths` and `ignore_vendor_vex` to MCP `uirapia_scan` and `uirapia_image_scan` (workspace-confined, no symlinks), return `vex_suppressions` counts grouped by provenance label on `uirapia_scan`, and emit `"vex_provenance": "local_openvex"` in `uirapia_triage_vex`.
   - Add `build_cyclonedx_bom_with_policy` and `build_openvex_document_with_policy` while keeping existing helpers backward-compatible.

6. **Resource & STRIDE Bounds:**
   - `MAX_BASELINE_BYTES = 32 MiB` per VEX/CSAF file
   - `MAX_VEX_JSON_DEPTH = 64`
   - `MAX_CSAF_BRANCH_DEPTH = 32`
   - `MAX_CSAF_PRODUCT_NODES = 100_000`
   - `MAX_CSAF_RELATIONSHIPS = 100_000`
   - `MAX_CSAF_RELATIONSHIP_HOPS = 8`
   - `MAX_CSAF_RULES = 200_000`
   - `MAX_VEX_DIR_DEPTH = 8`, `MAX_VEX_FILES = 256`, `MAX_VEX_DIR_ENTRIES = 4_096`

## Consequences

- **Positive:**
  - Operators can combine upstream vendor `csaf_vex`, external `OpenVEX`/`CycloneDX VEX`, local analyst baselines, and `Workspace Import Reachability` with explicit auditable provenance and zero new dependencies.
  - Strict intra-document fail-safe ordering and `--ignore-vendor-vex` prevent spoofed or conflicting vendor statements from hiding exploitable findings.
- **Trade-offs / Risks:**
  - CSAF 2.0 documents lacking `purl` or concrete `cpe` 2.3 identifiers are skipped conservatively (fail closed) rather than guessed by display name.
  - Very large vendor feeds exceeding `32 MiB` or `200_000` matched rules are rejected explicitly (`exit 2`); operators should pass scoped or per-product vendor feeds.
- **Security & License Impact:**
  - **Supply Chain (`Cargo.lock` / `deny.toml`):** Zero new third-party Cargo crates (`uirapia-sarif` reuses existing workspace `[dev-dependencies]` `proptest` and `tempfile`); `deny.toml` and `Apache-2.0` unchanged.
  - **Threat Model ([`threat-model.md`](../security/threat-model.md)):** Enforces byte, JSON depth, branch depth, node, relationship hop, rule count, directory traversal, and symlink caps; validates `--vex` fail-closed even under `--ignore-vendor-vex`; applies fail-safe intra-document conflict ordering and distro-isolated CPE 2.3 matching.
