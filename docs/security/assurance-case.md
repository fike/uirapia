# Security Assurance Case & Requirements

<!-- SPDX-License-Identifier: Apache-2.0 -->

This document presents Uirapia's formal **Security Assurance Case**, defining what users can and cannot expect from Uirapia, mapping system trust boundaries, and demonstrating how secure design principles and input allowlisting mitigate common implementation weaknesses. It complements [`docs/security/threat-model.md`](./threat-model.md).

## 1. Security Requirements & User Expectations

### What Users Can Expect
1. **Offline-by-Default Confidentiality:** Core commands (`scan`, `image`, `sbom`, `advisories status`, `advisories sync --dry-run`, `plugin list|verify`, `rules`, `merge`, `mcp`, `lsp`) perform **zero outbound network requests**; source code, lockfiles, and matched snippets never leave the host machine unless an explicit `uirapia advisories sync` command (without `--dry-run`) queries `OSV.dev` / `FIRST.org` / `CISA` over `rustls` TLS guarded by the 3-state provenance lattice and declarative `[advisories]` privacy policy (`exclude_packages`, `public_registries`, `only_verified_public`, opt-in `respect_goprivate`)—never printing private package names on `stderr` or in `--dry-run` skip summaries—(or an operator invokes an explicitly pinned external binary via `uirapia plugin run`).
2. **Memory Safety & Panic-Free Adversarial Parsing:** Compiled with `#![forbid(unsafe_code)]` and `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]` across workspace crates so malformed archives, minified source bundles, or hostile lockfiles fail cleanly without memory corruption or panics.
3. **Secret Redaction & Output Neutralization:** Detected credentials are masked via `redact_secret`, snippets across all engines are scrubbed for accidental keys (`scrub_secrets`), terminal/control and Unicode BiDi sequences are stripped (`sanitize_snippet`), and MCP payloads isolate untrusted repository snippets inside `<untrusted_code_snippet>` fences.
4. **Fail-Closed Verification & Exit Codes:** Configuration errors, workspace path escapes, broken custom YAML queries, corrupted caches, and `uirapia plugin run` `SHA-256` mismatches fail loudly with exit code `2` (while `uirapia plugin verify` exits `1` on digest mismatch — never silent pass-through).

### What Users Cannot Expect (Scope Limits)
- **Untrusted Host Execution Environment:** Uirapia assumes the local OS kernel, container/user account, and explicitly operator-trusted `~/.uirapia/plugins/uirapia-*` executables pinned via `uirapia plugin trust` are trusted.
- **Cryptographic Proof Against Compromised Upstreams After Sync:** `uirapia scan` evaluates local caches deterministically offline; integrity of upstream `OSV.dev` / `FIRST.org` / `CISA KEV` / `CISA Vulnrichment` feeds relies on WebPKI TLS (`rustls` + `webpki-roots`).
- **Exhaustive Whole-Program Formal Verification:** Tree-sitter SAST and import reachability prioritize deterministic, bounded single-pass speed and low false positives rather than full whole-program interprocedural symbolic execution.

## 2. Trust Boundaries & Data Flow

![Uirapia Trust Boundaries and Data Flow](../assets/trust-boundaries.svg)

| Boundary | Untrusted Crossing | Primary Controls Summary |
| :--- | :--- | :--- |
| **B1 — Hostile Workspace & Archives** | Arbitrary paths, symlinks, `.git` history & `--diff` commands, `Dockerfile`/K8s/Terraform/YAML rules, lockfiles, and `.tar`/`.gz`/`.zst` image layers | Canonical workspace confinement, hardened `git` argv/env pinning, bounded stdout/stderr drains with RAII guards, and strict archive depth/byte/count caps. |
| **B2 — Remote HTTPS Advisory Feeds** | DNS/HTTP redirects, SSRF/userinfo URL spoofing, OSV `v.id` path traversal, malformed JSON, query injection from OSV aliases, gzip ratio or nesting-depth bombs, oversized or fan-out HTTP payloads | Strict `https://` URI parsing (`max_redirects(0)`), CVE/OSV ID allowlists, bounded HTTP/Vulnrichment stream caps, gzip ratio ceilings, and WebPKI `rustls` TLS. |
| **B3/B4 — MCP & LSP Interfaces** | Malicious prompt-injection comments in code/rules/SBOMs, non-object/wrong-typed/unknown MCP args, invalid UTF-8 frames, requests trying to read `/etc` or write outside repo, or overwrite arbitrary workspace JSON via `uirapia_triage_vex` | Workspace-root & no-symlink confinement, strict JSON schemas & response caps, fail-closed `triage_vex` guards, XML metadata escaping, and `<untrusted_code_snippet>` fencing. |
| **B5 — Subprocess Plugins & Releases** | Workspace-planted executables, tampered plugin binaries, compromised build distribution | `[a-z0-9_-]` plugin allowlist, `~/.uirapia/plugins` isolation with pre-spawn `SHA-256` checks, and signed Sigstore/SLSA release provenance. |

### Enforced Controls by Trust Boundary

**B1 — Hostile Workspace & Archives**
- `discover_workspace_candidates` canonicalizes paths and blocks root-escaping symlinks; `normalize_archive_path` rejects `..`/prefixes.
- Both `git log` history scanning and `git diff` / `git ls-files` `--diff` enumeration pin `--no-pager --literal-pathspecs -c core.quotepath=false -c core.fsmonitor=false -c core.hooksPath= -c core.attributesFile= -c protocol.allow=never -c core.sshCommand=false -c credential.helper= -c diff.external= -c gpg.program=false --no-ext-diff --no-textconv --no-color`.
- Git subprocesses set `GIT_NO_LAZY_FETCH=1` and `GIT_TERMINAL_PROMPT=0` (plus `GIT_CONFIG_NOSYSTEM=1` and `GIT_CONFIG_GLOBAL=/dev/null|NUL` on `--diff`), scrub inherited `GIT_*` repo/hook/config/transport env vars, bound stdout (`16 MiB` on `--diff`), drain `stderr` concurrently (`8 KiB` to EOF) with RAII kill/wait guards, and unquote C-escaped diff paths.
- Strict depth/byte/count limits prevent resource-exhaustion bombs.

**B2 — Remote HTTPS Advisory Feeds**
- `parse_sync_url` (`ureq::http::Uri`) enforces `https://` (or exact `127.0.0.1` / `localhost` / `[::1]` loopback for tests) while rejecting userinfo `@`, fragments `#`, backslashes, and control characters.
- `ureq::Agent` enforces `.https_only(true)` and `.max_redirects(0)` with explicit 3xx/non-2xx rejection (`ensure_http_success`), and `rustls` validates WebPKI certificates with no plain-HTTP fallback.
- `validate_osv_vuln_id` enforces `1..=128` `[A-Za-z0-9._-]` without `..`; `normalize_valid_cve` enforces strict `CVE-YYYY-NNNN...` allowlists.
- `read_bounded_body` caps HTTP reads (`4 MiB` EPSS, `16 MiB` OSV/KEV) alongside `10_000` unique ID and `128 MiB` cumulative hydration caps.
- `CISA Vulnrichment` streams enforce `CVE_RECORD`/`cveId`/`content.id`/enum validation, `2 MiB` CVE / `16 MiB` index & compressed / `32 MiB` cumulative / `500`-CVE / `500_000` index-entry caps, `MAX_VULNRICHMENT_JSON_DEPTH = 32`, and `100:1` gzip ratio ceiling after `256 KiB` floor.

**B3/B4 — MCP & LSP Interfaces**
- `resolve_confined_path` confines every read/write (including `vex_paths`) inside canonical workspace root with `ensure_no_symlink_between` (supporting OS parent aliases while rejecting workspace-interior symlinks and `..`).
- All 9 MCP tools enforce `additionalProperties: false`, MCP `annotations`, `-32602` validation errors, `-32700` recovery on invalid UTF-8, `-32600` error frame + exit `2` on lines exceeding `MAX_MCP_LINE_BYTES` (`4 MiB`), `DEFAULT_MAX_FINDINGS = 200` (max `1_000`), `MAX_PLUGIN_ARGS = 64` (`4 KiB` each), `MAX_MCP_RESPONSE_BYTES = 2 MiB`, and fail-closed baseline loading on `uirapia_run_plugin`.
- `triage_vex` validates 64-hex fingerprints, SSVC decisions, and OpenVEX enums, emits `vex_provenance: "local_openvex"`, loads `uirapia.toml` fail-closed (rejecting corrupt, unknown-field, or symlinked configs), blocks suppressing any finding as `not_affected` without an explicit `vex_justification`, and blocks suppressing any finding as `fixed` without verifiable remediation evidence (commit SHA, PR/issue ID, advisory ID, or patched version) in `justification` (preventing omitted or downgraded `ssvc_decision` hints from bypassing the SSVC `Act` guard).
- `triage_vex` enforces cross-platform canonical-root confinement via `ensure_no_symlink_between`, refuses case-insensitive reserved directories (`.git`, `target`, `node_modules`, `.vscode`, `.claude`, `.cursor`, `.github`, `.agents`), and requires strict `Baseline` (`#[serde(deny_unknown_fields)]` with `entries[]`) or `OpenVEX` (`statements[]`) schemas on existing `.json` targets before bounded read (`read_bounded_regular_file`, `32 MiB`) and atomic no-symlink persistence (`safe_write_file_atomic_no_symlink`).
- Non-truncating `sanitize_metadata_field` escapes XML brackets across all `Finding`, `RuleMetadata`, and `uirapia_sbom` fields (plus `SECURITY BOUNDARY` note on `uirapia_sbom`), and `wrap_untrusted_snippet` fences snippets inside `<untrusted_code_snippet>`.

**B5 — Subprocess Plugins & Releases**
- `validate_plugin_name` enforces `[a-z0-9_-]` allowlists; plugins load strictly from `~/.uirapia/plugins` with `symlink_metadata` check and pre-spawn `SHA-256` verification (`plugins.toml`).
- Release assets ship `SHA256SUMS.txt`, keyless Sigstore Cosign bundles, and GitHub SLSA Build Provenance attestations.

## 3. Application of Secure Design Principles

| Principle | How Uirapia Implements It |
| :--- | :--- |
| **Least Privilege & Offline Default** | Network I/O is disabled by default in `scan`, `image`, `sbom`, `mcp`, and `lsp`; MCP exposes read/triage tools only and cannot call `plugin trust` or `plugin remove`. |
| **Complete Mediation** | Every file walk (`ignore`), custom rule directory (`[rules].dirs`), `uirapia_scan` target, `uirapia_triage_vex` write path, and OCI archive path passes centralized canonicalization and symlink validation. |
| **Economy of Mechanism** | Single-pass `O(F + R)` read dispatch shares one file buffer and one `Tree-sitter` CST across engines, eliminating redundant parsers and external orchestrator glue. |
| **Fail-Safe Defaults** | Missing/corrupt caches or invalid rules/configs fail with explicit non-zero exit code `2`; matched secrets are always redacted and cross-engine snippets scrubbed before output. |
| **Open Design & Assurance by Construction** | All code, rules, ADRs, fuzz targets (`fuzz/`), and verification gates (`cargo xtask verify`, `cargo llvm-cov >= 80%`, CodeQL, `cargo deny`) are public under Apache-2.0. |

## 4. Mitigation of Common Implementation Weaknesses (`Input Allowlisting` & `Hardening`)

| Weakness Class (`CWE`) | Architectural & Code Mitigation | Verification Evidence |
| :--- | :--- | :--- |
| **Memory Corruption (`CWE-119`, `CWE-787`)** | `#![forbid(unsafe_code)]` across workspace crates and `fuzz/` harnesses; safe slice indexing via `.get(...)` only (enforced by Clippy `-D warnings`). | Compiler lints + `cargo test` + 6 `cargo-fuzz` targets (`fuzz/`, including `fuzz_sast_tree_sitter` across all 10 C/C++ Tree-sitter languages). |
| **Command Injection (`CWE-78`)** | Zero `sh -c` invocation anywhere in Rust code; `Command::new` uses explicit argument arrays with `--` end-of-options separators and `validate_git_ref` / `validate_plugin_name` allowlists. | `UIRAPIA-RS-001` self-dogfooding (`0` findings) + unit tests. |
| **Path & Archive Traversal (`CWE-22`, `CWE-59`)** | Allowlist-based path confinement inside canonical workspace roots, per-component `symlink_metadata` checks, `O_NOFOLLOW \| O_NONBLOCK` cache open with `(dev, ino)` verification and future-`mtime` fail-closed checks, `validate_osv_vuln_id` traversal rejection, and `normalize_archive_path` in `uirapia-sca::tar_stream`. | `adversarial_symlink_outside_workspace_is_blocked`, `open_cache_file_no_follow_rejects_symlink_and_nonblocks_fifo`, `validate_osv_vuln_id_*`, and CLI traversal tests. |
| **ReDoS & Decompression/Parsing Bombs (`CWE-400`, `CWE-1333`)** | Linear-time `regex`/`aho-corasick`, `MAX_AST_DEPTH = 256`, `QueryCursor::set_match_limit(1024)`, bounded YAML/HCL/JSONC/attack-chain/lockfile limits, `8 GiB` & `100:1` OCI archive caps (`128 MiB` `LayerSummary` RAM cap), and bounded HTTP readers (full tables in [`threat-model.md`](./threat-model.md#3-resource-bounds--dos-mitigations)). | Property tests (`proptest`) + `attack_chains_properties` dense linear benchmark + `fuzz_lockfiles_and_tar` / `fuzz_iac_and_oci` + `cargo llvm-cov >= 80%`. |
| **Broken TLS / MITM / SSRF (`CWE-295`, `CWE-319`, `CWE-918`)** | `rustls` + `webpki-roots` TLS 1.2/1.3 with strict certificate validation by default; `parse_sync_url` (`ureq::http::Uri`) allows only `https://` in production (exact loopback HTTP reserved for local unit mocks) while blocking userinfo `@`, fragments, and control chars; `ureq::Agent` sets `.https_only(true)` and `.max_redirects(0)` with explicit 3xx rejection; `install.sh` downloads over `HTTPS` and verifies `SHA-256`. | `validate_api_url_rejects_ssrf_*`, `rejects_osv_http_redirects_without_following`, `rejects_epss_and_kev_redirects`, `no_enrich_redirect_oversize_and_500_guards_hold`, and `is_loopback_http_uses_strict_uri_host_matching` in `uirapia-sca`. |
| **Terminal & Prompt Injection (`CWE-150`, `CWE-94`)** | `sanitize_snippet` and non-truncating `sanitize_metadata_field` remove ANSI CSI/OSC escapes and Unicode BiDi overrides (`U+202A..U+202E`, `U+2066..U+2069`), `redact_secret` masks secrets, allowlist-only AIBOM extraction drops MCP `env`/`headers` values, raw `args`, URL credentials/private hosts, `Modelfile` prompts, and Markdown bodies (`scrub_sbom_report` + `sanitize_aibom_endpoint_url`), and MCP fences all `Finding`/`RuleMetadata`/`uirapia_sbom` fields plus `<untrusted_code_snippet>` tags. | `prop_sanitize_snippet_*` + `sanitize_metadata_field_*` + `aibom_redaction_properties` + `fuzz_lsp_and_mcp` + `mcp` unit/CLI integration tests. |
