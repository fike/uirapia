<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR 0012: Live FIRST.org EPSS + CISA KEV Sync Enrichment and pnpm / Yarn Lockfile Parsers

- **Status:** Accepted
- **Date:** 2026-12-11
- **Deciders:** Uirapia maintainers
- **License:** Apache-2.0

## Context

Per [Issue #19](https://github.com/fike/uirapia/issues/19), completing the `v0.2.0` Software Composition Analysis (`SCA`) roadmap requires two cohesive capabilities without violating Uirapia's defining constraints:

1. **Live Exploitability Enrichment (`FIRST.org` EPSS Score + Percentile & `CISA KEV`) during `uirapia advisories sync`:** While `uirapia advisories sync` already queries `OSV.dev` in batches over `rustls`, the resulting `.uirapia-advisories.json` records left `epss = 0.0` and `kev = false` (`epss_percentile` absent), restricting live exploitability telemetry to the built-in curated catalog. Meanwhile, `FIRST.org` returns both `epss` (probability) and `percentile` in every EPSS API response row at zero additional network cost.
2. **Additional JS/TS Lockfile Coverage (`pnpm-lock.yaml` and `yarn.lock`):** JavaScript and TypeScript monorepos frequently lock dependencies via `pnpm` (`v5.4` and `v6–v9` formats) or `Yarn` (`Classic v1` and `Berry v2–v4` formats) alongside `package-lock.json`.

Both additions must preserve:
- **100% Offline-by-Default Scanning:** `uirapia scan`, `uirapia image`, and `uirapia sbom` must never make outbound network requests.
- **Zero New Dependencies & `< 20 MiB` Release Binary Budget (`ADR 0003`):** Reuse existing `ureq`, `rustls`, and `serde_json` without pulling in heavy or deprecated DOM YAML crates (`serde_yaml`, `yaml-rust2`).
- **Linear-Time Bounded Parsing:** Every lockfile and remote HTTP payload is untrusted input.

## Considered Alternatives

1. **Query EPSS/KEV Dynamically During `uirapia scan`:** Breaks air-gapped CI determinism, adds variable network latency to every IDE/agent scan, and conflicts with `uirapia`'s offline-first design. **Rejected.**
2. **Add `serde_yaml` / `serde_yml` for `pnpm-lock.yaml` Parsing:** Introduces extra transitive code and YAML anchor/alias expansion surfaces, risking the `< 20 MiB` release binary budget. **Rejected.**
3. **Explicit Opt-In Sync Enrichment + Zero-Dependency Line-State JS Lockfile Parsers:** Enrich matched `CVE` entries during `uirapia advisories sync` (`FIRST.org` EPSS batching + single `CISA KEV` catalog fetch) using bounded `rustls` reads, persist `epss` + `epss_percentile` + `kev` in `.uirapia-advisories.json`, and parse `pnpm-lock.yaml` and `yarn.lock` via zero-dependency linear `O(N)` state machines feeding existing `npm` import reachability and `pkg:npm/...` `PURL` builders. **Selected.**

## Decision

1. **Exploitability Schema Expansion (`epss_percentile: Option<f64>`):**
   - Add `epss_percentile: Option<f64>` (`#[serde(default, skip_serializing_if = "Option::is_none")]`) to `AdvisoryEntry` (`uirapia-sca`), `Finding` (`uirapia-core`), and `SbomVulnerability` (`uirapia-core`).
   - Emit and ingest `properties.epss_percentile` in `uirapia-sarif` (`findings_to_sarif` and `sarif_to_findings`) and `uirapia:epss_percentile` in `CycloneDX 1.6` vulnerability properties (`uirapia-sarif::cyclonedx`).
   - Expose `epss_percentile` automatically in `uirapia scan --format json` and confined `uirapia_scan` MCP results when present.

2. **Opt-In `FIRST.org` EPSS & `CISA KEV` Sync (`uirapia-sca::epss_kev_sync`):**
   - Extend `uirapia advisories sync` with `--epss-url <URL>`, `--kev-url <URL>`, and `--no-enrich` (default endpoints: `https://api.first.org/data/v1/epss` and `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`).
   - Query `FIRST.org` EPSS in batches of up to `80` strictly validated `CVE-YYYY-NNNN...` IDs, decoding both stringified and JSON numeric floats in `[0.0, 1.0]` for `epss` and `percentile`.
   - Fetch the `CISA KEV` JSON feed once per sync when at least one `CVE-*` candidate exists and mark `kev = true` for matching `cveID` entries.
   - Preserve hermetic mock-server ergonomics: when `osv_api_url` targets a loopback HTTP server without explicit `--epss-url`/`--kev-url`, automatic enrichment skips live public endpoints unless explicitly configured.

3. **Bounded `pnpm-lock.yaml` and `yarn.lock` Parsers (`uirapia-sca::js_lockfiles`):**
   - **`pnpm-lock.yaml`:** Support `packages:` (v5.4–v9) and `snapshots:` (v9), leading `/` normalization, scoped packages (`@scope/pkg`), peer-dependency suffixes (`(...)` / `_...`), `npm:` aliases, v5 `/pkg/version` and `/@scope/pkg/version` descriptors, and optional 4-space `name:`/`version:` child overrides while skipping local `link:` / `file:` / `workspace:` entries.
   - **`yarn.lock`:** Support `Classic v1` (`version "x.y.z"`) and `Berry v2–v4` (`version: x.y.z`), quoted multi-selector headers, scoped packages, `@npm:` aliases, `@patch:` descriptors, and ignore `__metadata:` blocks plus `@workspace:`, `@portal:`, `@link:`, and `@file:` entries (`0.0.0-use.local`).
   - Feed both directly into `npm` workspace import reachability (`js`/`ts`/`tsx`/`jsx`/`mjs`/`cjs`), `CycloneDX 1.6` / `OpenVEX v0.2.0` `pkg:npm/...` `PURL` emission, `uirapia image` container scanning, and the `fuzz_lockfiles_and_tar` `cargo-fuzz` harness.

## Security & Supply-Chain Consequences

- **Supply Chain (`Cargo.lock`):** Zero new external crates (`0` changes to workspace `Cargo.lock`).
- **Threat Model (`docs/security/threat-model.md`):**
  - **SSRF & Transport Security:** All OSV, EPSS, and KEV URLs reject plaintext non-loopback `http://` schemes upfront via `validate_api_url` (`https://` or loopback HTTP test servers only).
  - **Query Parameter Injection:** Only normalized `CVE-YYYY-NNNN...` identifiers (`9..=32` uppercase `[A-Z0-9-]`) may enter `?cve=` queries; non-CVE OSV aliases (`GHSA-*`, `GO-*`, `RUSTSEC-*`) are ignored during EPSS/KEV lookup.
  - **Denial of Service:** All HTTP responses enforce bounded reads (`4 MiB` EPSS, `16 MiB` KEV, `16 MiB` OSV); JS lockfile parsers reject YAML anchors/aliases, cap key sizes (`512` bytes), and cap extracted entries at `100,000` dependencies per file without recursion.
  - **Information Integrity:** Every parsed package name and version undergoes existing control/BiDi stripping and percent-encoding before `PURL`, SARIF, or terminal rendering.
