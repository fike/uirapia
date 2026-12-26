<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR 0014: Compact CISA Vulnrichment SSVC Signal Sync and Offline Index

- **Status:** Accepted
- **Date:** 2026-12-26
- **Deciders:** Uirapia maintainers
- **License:** Apache-2.0

## Context

Per [Issue #22](https://github.com/fike/uirapia/issues/22), closing the prioritization gap for actively exploited CVEs requires authoritative SSVC decision inputs beyond static CVSS scores and raw `EPSS`/`KEV` flags ([ADR 0012](./0012-live-epss-kev-sync-and-pnpm-yarn-lockfiles.md)). [CISA Vulnrichment](https://github.com/cisagov/vulnrichment) publishes CVE 5.1 `containers.adp[]` records containing three core SSVC decision points:

- **`Exploitation`**: `none` | `poc` | `active`
- **`Automatable`**: `no` | `yes`
- **`Technical Impact`**: `partial` | `total`

However, cloning or unpacking the full `cisagov/vulnrichment` repository (hundreds of thousands of individual CVE 5.1 JSON files totaling hundreds of megabytes) directly on developer laptops or CI runners violates Uirapia's low-memory RSS target, `< 20 MiB` release binary budget ([ADR 0003](./0003-modular-plugins-and-roadmap.md)), and offline-by-default CLI ergonomics.

At the same time, Uirapia must preserve:

1. **100% Offline-by-Default Scanning:** `uirapia scan`, `uirapia image`, `uirapia sbom`, `uirapia advisories status`, and `uirapia mcp` must never initiate outbound network requests.
2. **Compact In-Memory Footprint:** Target `<= 4 bytes` in-memory overhead per indexed CVE inside `AdvisoryEntry` and offline caches.
3. **Zero New Cargo Dependencies:** Reuse existing `rustls`, `ureq`, `flate2`, `rayon`, `serde`, and `serde_json` (`Cargo.lock` and `deny.toml` unchanged).
4. **Bounded Hostile-Feed Parsing:** Enforce HTTPS-only transport, zero HTTP redirects, decompression-ratio ceilings, JSON nesting-depth limits, and byte/entry/fan-out caps during explicit `uirapia advisories sync`.

## Considered Alternatives

1. **Option A — Targeted CVE 5.1 ADP Lookup per Matched CVE:**
   - Construct deterministic raw file URLs `{base_url}/{year}/{bucket}xxx/{CVE}.json` against `https://raw.githubusercontent.com/cisagov/vulnrichment/develop` strictly for the unique CVEs already matched by `OSV.dev` sync.
   - **Pros:** Zero external proxy or custom mirror infrastructure required; `O(M)` requests bounded to the repository's matched CVEs (`MAX_VULNRICHMENT_CVES = 500`, `6`-thread Rayon pool); HTTP `404` cleanly represents an unenriched CVE; streams CVE 5.1 JSON directly through typed `serde` structs without building a `serde_json::Value` DOM.
   - **Cons:** Higher round-trip count than a single pre-indexed feed when a workspace matches hundreds of CVEs; depends on upstream GitHub raw file availability unless mirrored.
2. **Option B — Compact Pre-Indexed / Packed Feed (`.json` / `.json.gz`):**
   - Fetch a single pre-indexed JSON (optionally gzip-compressed) map (`{"CVE-...": {...}}` or `{"schema_version": 1, "ssvc": {"CVE-...": {...}}}`) from an enterprise mirror or release artifact.
   - **Pros:** Single HTTP GET; streaming `serde::de::Visitor` / `DeserializeSeed` skips non-matching CVEs via `IgnoredAny` so peak RAM remains `O(M)` even across 300k-CVE feeds; ideal for air-gapped mirrors and CI caches.
   - **Cons:** Requires an upstream publisher or internal mirror to produce the compacted index artifact (CISA does not currently publish a single official packed SSVC JSON file).
3. **Full Repository Clone / Bulk Zip Download / Scan-Time Network Lookups (Rejected):**
   - Cloning or downloading hundreds of megabytes wastes disk/RSS/CI minutes and adds unnecessary archive complexity; querying feeds during `uirapia scan` breaks air-gapped determinism and adds variable latency to IDE/MCP workflows.

## Decision

Adopt a **hybrid dual-mode ingestion strategy** paired with a **1-byte bit-packed `SsvcSignals` type**:

1. **1-Byte Bit-Packed `SsvcSignals` (`uirapia-core`, re-exported from `uirapia-sca`):**
   - Define `SsvcExploitation` (`none` | `poc` | `active`), `SsvcAutomatable` (`no` | `yes`), and `SsvcTechnicalImpact` (`partial` | `total`).
   - Pack all three optional dimensions into `#[repr(transparent)] pub struct SsvcSignals(NonZeroU8)`:
     - Bits `0..=1`: `exploitation` (`0` = absent, `1` = `None`, `2` = `Poc`, `3` = `Active`)
     - Bits `2..=3`: `automatable` (`0` = absent, `1` = `No`, `2` = `Yes`)
     - Bits `4..=5`: `technical_impact` (`0` = absent, `1` = `Partial`, `2` = `Total`)
     - Bits `6..=7`: reserved (`0`)
   - Because `NonZeroU8` provides niche optimization, both `size_of::<SsvcSignals>()` and `size_of::<Option<SsvcSignals>>()` are **`1 byte`** — 4× tighter than the `<= 4 bytes` target — enforced by compile-time `const` assertions.
   - Serialize/deserialize readable JSON objects (`{"exploitation": "...", "automatable": "...", "technical_impact": "..."}`, skipping absent keys and rejecting empty `{}` or unknown fields).
   - Provide `const fn is_complete(self) -> bool` and conservative lattice merge `const fn merged_with(self, other: Self) -> Self` (`Active > Poc > None`, `Yes > No`, `Total > Partial`) for combining multiple CVE aliases.

2. **Hybrid Dual-Mode `uirapia advisories sync` (`--vulnrichment-url <URL>`):**
   - Default `--vulnrichment-url` to `https://raw.githubusercontent.com/cisagov/vulnrichment/develop` (Option A targeted CVE 5.1 ADP lookup).
   - Automatically switch to Option B streaming compact index mode whenever the normalized `--vulnrichment-url` ends with `.json` or `.json.gz` (ASCII case-insensitive).
   - Honor `--no-enrich` (skips Vulnrichment alongside `EPSS`/`KEV`) and preserve hermetic loopback-OSV mock behavior (skipping default public endpoints when `--api-url` targets loopback HTTP without explicit `--vulnrichment-url`).
   - Prefer `CISA-ADP` (`providerMetadata.shortName == "CISA-ADP"` or `orgId == "134c704f-9b21-4f2e-91b3-4a467353bcc0"`) when multiple ADP containers carry SSVC metrics.
   - Prioritize targeted lookups deterministically (`kev == true` first, then highest `epss`, then lexicographical CVE ID) capped at `MAX_VULNRICHMENT_CVES = 500`.

3. **Backward-Compatible Offline Cache & Status Telemetry:**
   - Extend `AdvisoryEntry` with `#[serde(default, skip_serializing_if = "Option::is_none")] pub ssvc: Option<SsvcSignals>`, keeping existing `.uirapia-advisories.json` files 100% compatible and keeping `uirapia scan` strictly offline.
   - Extend `OsvSyncReport` with `ssvc_enriched_count`.
   - Extend `AdvisoryDbStatus` (surfaced by both `uirapia advisories status` and MCP `uirapia_advisories_status`, [ADR 0010](./0010-agentic-mcp-triage-and-advisory-telemetry.md)) with `ssvc_advisories_count`, `ssvc_complete_count`, `ssvc_active_exploitation_count`, `ssvc_automatable_count`, and `vulnrichment_status` (`"missing"`, `"invalid"`, `"empty"`, `"unenriched"`, `"stale"`, `"fresh"`).

## Consequences

- **Positive:**
  - `1 byte` per `Option<SsvcSignals>` in memory (`4×` better than the `<= 4 B` target) with zero extra heap allocations per CVE.
  - Zero-proxy compatibility with upstream `cisagov/vulnrichment` out of the box **and** single-request streaming `.json`/`.json.gz` support for enterprise mirrors.
  - Full foundation in place for deterministic SSVC v2.1 & CISA BOD 26-04 triage (`#23`) without touching `.uirapia-advisories.json` again.
  - `uirapia scan`, `uirapia image`, `uirapia sbom`, `uirapia advisories status`, and `uirapia mcp` remain 100% offline.
- **Trade-offs / Risks:**
  - Workspaces matching more than `500` unique CVEs in targeted mode truncate lower-priority tail lookups (mitigated by `KEV`-first / `EPSS`-descending prioritization and by Option B compact mirrors).
  - Upstream GitHub raw URL rate limits or unenriched CVEs can leave some records partial or `ssvc: None`; status telemetry surfaces exact coverage counts (`ssvc_advisories_count`, `ssvc_complete_count`).
- **Security & License Impact:**
  - **Supply Chain (`Cargo.lock` / `deny.toml`):** Zero new Cargo dependencies; `Apache-2.0` unchanged.
  - **Threat Model ([`threat-model.md`](../security/threat-model.md)):**
    - **Spoofing / Tampering:** Enforce HTTPS-only endpoints via `rustls` (exact loopback HTTP allowed for unit/smoke mocks only), `max_redirects(0)` with explicit 3xx rejection, strict `CVE_RECORD` / `containers` / `cveMetadata.cveId` / `content.id` verification, strict SSVC enum validation, and `#[serde(deny_unknown_fields)]` on wire payloads.
    - **Denial of Service:** Stream responses directly through bounded readers enforcing `MAX_VULNRICHMENT_CVE_BYTES = 2 MiB`, `MAX_VULNRICHMENT_INDEX_BYTES = 16 MiB`, `MAX_VULNRICHMENT_COMPRESSED_BYTES = 16 MiB`, `MAX_TOTAL_VULNRICHMENT_BYTES = 32 MiB`, `MAX_VULNRICHMENT_CVES = 500`, `MAX_COMPACT_INDEX_ENTRIES = 500_000`, `MAX_VULNRICHMENT_JSON_DEPTH = 32`, and `100:1` gzip decompression ratio ceiling after a `256 KiB` floor (both for `.json.gz` magic-header streams and `Content-Encoding: gzip` HTTP responses).
    - **No Unsolicited Network Access:** Outbound HTTP calls occur solely during explicit `uirapia advisories sync` when `--no-enrich` is not set.
