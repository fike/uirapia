<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR 0010: Agentic MCP Triage (`uirapia_triage_vex`) and Advisory Telemetry (`uirapia_advisories_status`)

- **Status:** Accepted
- **Date:** 2026-12-10
- **Deciders:** Uirapia maintainers
- **License:** Apache-2.0

## Context

Uirapia's built-in `uirapia mcp` server already exposes scanning, SBOM/OpenVEX generation, container archive inspection, rule explanations, and verified plugin execution. However, AI Code Agents operating the `uirapia-smart-triage` workflow still faced two gaps:

1. **No structured telemetry for offline SCA advisory freshness:** Agents running `uirapia_scan` had no MCP tool to inspect whether `.uirapia-advisories.json` was present, valid, stale, or covering workspace lockfiles without falling back to ad-hoc shell commands or raw JSON parsing.
2. **No schema-validated MCP persistence for OpenVEX / baseline triage:** Recording `not_affected` or `under_investigation` decisions required agents to manually edit `.uirapia-baseline.json` or OpenVEX JSON-LD documents, risking malformed schemas, stripped AST fingerprints, symlink escapes, or arbitrary file overwrites inside MCP sessions.

At the same time, allowing an MCP server to initiate outbound HTTP requests to external vulnerability feeds on untrusted prompts breaks Uirapia's offline-by-default agent isolation and opens SSRF/exfiltration vectors.

## Considered Alternatives

1. **Free-form File Writes by LLM Agents:** Rely on editor/agent file-editing tools to mutate `.uirapia-baseline.json` or OpenVEX files directly. Rejected due to frequent JSON-LD schema drift, unvalidated `uirapia fingerprint:` bindings, and lack of `.json`/symlink confinement guarantees inside Uirapia.
2. **Expose Live `OSV.dev` Sync Over `MCP`:** Add `uirapia_advisories_sync` directly to `uirapia mcp` performing outbound network requests. Rejected to keep `uirapia mcp` 100% offline by default and prevent indirect prompt injection from triggering network lookups or arbitrary URL requests (`api_url`).
3. **Read-Only Advisory Telemetry (`uirapia_advisories_status`) + Strictly Confined VEX Persistence (`uirapia_triage_vex`) + CLI Parity (`uirapia advisories status`):** Expose cache/lockfile freshness telemetry without network I/O, persist triage statements only to validated `.json` files inside the workspace root with strict `SHA-256` fingerprint and OpenVEX validation, and provide matching `uirapia advisories status` telemetry in the CLI. Selected.

## Decision

1. **Offline Advisory Telemetry (`uirapia_advisories_status` & `uirapia advisories status`):**
   - Inspect built-in catalog counts alongside the resolved offline `.uirapia-advisories.json` (or confined custom `--advisory-db` / `advisory_db` JSON file), workspace lockfiles discovered in `O(walk)` without reading source buffers, ecosystem breakdown, `CISA KEV` count, `EPSS >= 0.10` count, cache modification timestamp (`UTC RFC 3339`), age in seconds, and `sync_recommended`.
   - Enforce `symlink_metadata`, regular-file, workspace containment (`advisory_db`), and `32 MiB` (`MAX_ADVISORY_CACHE_BYTES`) caps; return explicit errors (`cache_valid: false` in JSON / exit code `2` in CLI) on corrupt caches.
2. **Confined OpenVEX & Baseline Persistence (`uirapia_triage_vex`):**
   - Require a canonical 64-char hex `fingerprint`, validated `rule_id` (`1..=128` chars), canonical OpenVEX v0.2.0 `status` (`not_affected`, `under_investigation`, `fixed`, `affected`), optional OpenVEX `vex_justification` (allowed only when `status == "not_affected"`), non-trivial sanitized `justification` (`>= 8` chars, ANSI/BiDi stripped), and optional `pkg:` PURL.
   - Confine `baseline_path` (default `.uirapia-baseline.json`) strictly inside `allowed_root` with `.json` extension enforcement, `.git`/`target`/`node_modules`/`..` component rejection, per-component `symlink_metadata` symlink rejection, `4 MiB` cap, and schema mismatch protection (refusing to overwrite an existing `.uirapia-baseline.json` as OpenVEX or vice versa unless explicit formats match).
   - Auto-upsert statements by fingerprint (`inserted` / `updated`) while preserving `(uirapia fingerprint: <64-hex>)` for lossless round-trip suppression in `Baseline::from_json_str`.
3. **Zero New Dependencies (`Cargo.lock`):**
   - Reuse existing workspace crates (`uirapia-core`, `uirapia-sarif`, `uirapia-sca`, `uirapia-mcp`, `uirapia-cli`) with `0` new entries in `Cargo.lock` and `#![forbid(unsafe_code)]`.

## Security & Supply-Chain Consequences

- **Supply Chain (`Cargo.lock`):** Zero new external crates; release binary remains comfortably below the `20 MiB` (`ADR 0003`) budget.
- **Threat Model (`docs/security/threat-model.md`):** Indirect prompt injections cannot perform outbound SSRF through `uirapia mcp`, cannot spoof non-hex fingerprints or invalid OpenVEX statuses, cannot symlink-escape or overwrite non-JSON/repository source files via `baseline_path`, and cannot smuggle ANSI/BiDi control sequences into persisted OpenVEX/baseline artifacts.
