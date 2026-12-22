# Security Assurance Case & Requirements

<!-- SPDX-License-Identifier: Apache-2.0 -->

This document presents Uirapia's formal **Security Assurance Case**, defining what users can and cannot expect from Uirapia, mapping system trust boundaries, and demonstrating how secure design principles and input allowlisting mitigate common implementation weaknesses. It complements [`docs/security/threat-model.md`](./threat-model.md).

## 1. Security Requirements & User Expectations

### What Users Can Expect
1. **Offline-by-Default Confidentiality:** Core commands (`scan`, `image`, `sbom`, `advisories status`, `plugin list|verify`, `rules`, `merge`, `mcp`, `lsp`) perform **zero outbound network requests**; source code, lockfiles, and matched snippets never leave the host machine unless an explicit `uirapia advisories sync` command queries `OSV.dev` / `FIRST.org` / `CISA` over `rustls` TLS (or an operator invokes an explicitly pinned external binary via `uirapia plugin run`).
2. **Memory Safety & Panic-Free Adversarial Parsing:** Compiled with `#![forbid(unsafe_code)]` and `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]` across workspace crates so malformed archives, minified source bundles, or hostile lockfiles fail cleanly without memory corruption or panics.
3. **Secret Redaction & Output Neutralization:** Detected credentials are masked via `redact_secret`, snippets across all engines are scrubbed for accidental keys (`scrub_secrets`), terminal/control and Unicode BiDi sequences are stripped (`sanitize_snippet`), and MCP payloads isolate untrusted repository snippets inside `<untrusted_code_snippet>` fences.
4. **Fail-Closed Verification & Exit Codes:** Configuration errors, workspace path escapes, broken custom YAML queries, corrupted caches, and `uirapia plugin run` `SHA-256` mismatches fail loudly with exit code `2` (while `uirapia plugin verify` exits `1` on digest mismatch — never silent pass-through).

### What Users Cannot Expect (Scope Limits)
- **Untrusted Host Execution Environment:** Uirapia assumes the local OS kernel, container/user account, and explicitly operator-trusted `~/.uirapia/plugins/uirapia-*` executables pinned via `uirapia plugin trust` are trusted.
- **Cryptographic Proof Against Compromised Upstreams After Sync:** `uirapia scan` evaluates local caches deterministically offline; integrity of upstream `OSV.dev` / `FIRST.org` / `CISA KEV` feeds relies on WebPKI TLS (`rustls` + `webpki-roots`).
- **Exhaustive Whole-Program Formal Verification:** Tree-sitter SAST and import reachability prioritize deterministic, bounded single-pass speed and low false positives rather than full whole-program interprocedural symbolic execution.

## 2. Trust Boundaries & Data Flow

```mermaid
flowchart LR
  B1["Untrusted Workspace Files, Git History & OCI Tarballs"] -->|"Boundary 1: Path Confinement & Byte Caps"| Core["uirapia-core & Parallel Engines"]
  B2["Remote HTTPS Advisory Feeds (OSV, EPSS, KEV)"] -->|"Boundary 2: TLS 1.2/1.3 & Response Caps"| Sca["uirapia-sca Sync"]
  Sca -->|"Local Cache JSON"| Core
  B3["Untrusted Editor/LLM Stdio Client (MCP/LSP)"] -->|"Boundary 3: Workspace Confinement & No Network"| Proto["uirapia-mcp / uirapia-lsp"]
  Core -->|"Boundary 4: Snippet Scrubbing & XML Escaping"| Proto
  Core -->|"Boundary 5: SHA-256 Pinning & Stdio Caps"| Plug["Trusted External Subprocess Plugins"]
```

| Boundary | Untrusted Crossing | Enforced Controls |
| :--- | :--- | :--- |
| **B1 — Hostile Workspace & Archives** | Arbitrary paths, symlinks, `.git` history diffs, `Dockerfile`/K8s/Terraform/YAML rules, lockfiles, and `.tar`/`.gz`/`.zst` image layers | `discover_workspace_candidates` canonicalizes paths and blocks root-escaping symlinks; `normalize_archive_path` rejects `..`/prefixes; `git` invocations pin `-c core.fsmonitor=false -c diff.external= -c diff.mnemonicPrefix=false -c diff.noprefix=false -c diff.submodule=short -c diff.suppressBlankEmpty=false -c protocol.allow=never -c core.sshCommand=false -c credential.helper= --cc --no-ext-diff --no-textconv --src-prefix=a/ --dst-prefix=b/ --`, set `GIT_NO_LAZY_FETCH=1` and `GIT_TERMINAL_PROMPT=0`, scrub inherited `GIT_*` repo/hook/transport env vars, drain `stderr` concurrently (`MAX_STDERR_BYTES = 8 KiB` to EOF), and unquote C-escaped diff paths; strict depth/byte/count limits prevent bombs. |
| **B2 — Remote HTTPS Advisory Feeds** | DNS/HTTP redirects, SSRF/userinfo URL spoofing, OSV `v.id` path traversal, malformed JSON, query injection from OSV aliases, oversized or fan-out HTTP payloads | `parse_sync_url` (`ureq::http::Uri`) enforces `https://` (or exact `127.0.0.1` / `localhost` / `[::1]` loopback for tests) while rejecting userinfo `@`, fragments `#`, backslashes, and control characters; `ureq::Agent` enforces `.https_only(true)` and `.max_redirects(0)` with explicit 3xx/non-2xx rejection (`ensure_http_success`); `validate_osv_vuln_id` enforces `1..=128` `[A-Za-z0-9._-]` without `..`; `normalize_valid_cve` enforces strict `CVE-YYYY-NNNN...` allowlists; `read_bounded_body` caps HTTP reads (`4 MiB` EPSS, `16 MiB` OSV/KEV) alongside `10_000` unique ID and `128 MiB` cumulative hydration caps; `rustls` validates WebPKI certificates with no plain-HTTP fallback. |
| **B3/B4 — MCP & LSP Interfaces** | Malicious prompt-injection comments in code/rules, requests trying to read `/etc` or write outside repo, or overwrite arbitrary workspace JSON via `uirapia_triage_vex` | `resolve_confined_path` confines every read/write inside canonical workspace root; `triage_vex` validates 64-hex fingerprints and OpenVEX enums, enforces cross-platform canonical-root confinement via `ensure_no_symlink_between` (supporting OS parent aliases while rejecting workspace-interior symlinks and `..`), refuses case-insensitive reserved directories (`.git`, `target`, `node_modules`, `.vscode`, `.claude`, `.cursor`, `.github`, `.agents`), requires strict `Baseline` (`#[serde(deny_unknown_fields)]` with `entries[]`) or `OpenVEX` (`statements[]`) schemas on existing `.json` targets before bounded read (`read_bounded_regular_file`, `32 MiB`) and atomic no-symlink persistence (`safe_write_file_atomic_no_symlink`); `wrap_untrusted_snippet` escapes `&`, `<`, `>` after `sanitize_snippet`. |
| **B5 — Subprocess Plugins & Releases** | Workspace-planted executables, tampered plugin binaries, compromised build distribution | `validate_plugin_name` enforces `[a-z0-9_-]` allowlists; plugins load strictly from `~/.uirapia/plugins` with `symlink_metadata` check and pre-spawn `SHA-256` verification (`plugins.toml`); release assets ship `SHA256SUMS.txt`, keyless Sigstore Cosign bundles, and GitHub SLSA Build Provenance attestations. |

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
| **Memory Corruption (`CWE-119`, `CWE-787`)** | `#![forbid(unsafe_code)]` across workspace crates and `fuzz/` harnesses; safe slice indexing via `.get(...)` only (enforced by Clippy `-D warnings`). | Compiler lints + `cargo test` + 5 `cargo-fuzz` targets (`fuzz/`). |
| **Command Injection (`CWE-78`)** | Zero `sh -c` invocation anywhere in Rust code; `Command::new` uses explicit argument arrays with `--` end-of-options separators and `validate_git_ref` / `validate_plugin_name` allowlists. | `UIRAPIA-RS-001` self-dogfooding (`0` findings) + unit tests. |
| **Path & Archive Traversal (`CWE-22`, `CWE-59`)** | Allowlist-based path confinement inside canonical workspace roots, per-component `symlink_metadata` checks, `O_NOFOLLOW \| O_NONBLOCK` cache open with `(dev, ino)` verification and future-`mtime` fail-closed checks, `validate_osv_vuln_id` traversal rejection, and `normalize_archive_path` in `uirapia-sca::tar_stream`. | `adversarial_symlink_outside_workspace_is_blocked`, `open_cache_file_no_follow_rejects_symlink_and_nonblocks_fifo`, `validate_osv_vuln_id_*`, and CLI traversal tests. |
| **ReDoS & Decompression/Parsing Bombs (`CWE-400`, `CWE-1333`)** | Linear-time `regex` / `aho-corasick` automata, `MAX_AST_DEPTH = 256`, `QueryCursor::set_match_limit(1024)`, `MAX_YAML_DEPTH = 32`, `MAX_HCL_DEPTH = 64`, `MAX_JSONC_DEPTH = 64`, `MAX_LOCKFILE_DEPENDENCIES = 100_000`, `MAX_ZSTD_WINDOW_BYTES = 32 MiB`, `MAX_ZSTD_SKIPPABLE_FRAME_BYTES = 16 MiB`, `MAX_ZSTD_SKIPPABLE_FRAMES = 1_024`, `MAX_SCANNED_LAYERS = 256`, shared cumulative `8 GiB` outer/inner archive cap, `100:1` decompression-ratio ceiling after `4 MiB` floor, `128 MiB` cumulative `LayerSummary` RAM cap with incremental payload reads, oversized `L`/`K`/`x` entry skipping, root manifest JSON-budget isolation, and bounded HTTP body readers. | Property tests (`proptest`) + `fuzz_lockfiles_and_tar` / `fuzz_iac_and_oci` + `cargo llvm-cov >= 80%`. |
| **Broken TLS / MITM / SSRF (`CWE-295`, `CWE-319`, `CWE-918`)** | `rustls` + `webpki-roots` TLS 1.2/1.3 with strict certificate validation by default; `parse_sync_url` (`ureq::http::Uri`) allows only `https://` in production (exact loopback HTTP reserved for local unit mocks) while blocking userinfo `@`, fragments, and control chars; `ureq::Agent` sets `.https_only(true)` and `.max_redirects(0)` with explicit 3xx rejection; `install.sh` downloads over `HTTPS` and verifies `SHA-256`. | `validate_api_url_rejects_ssrf_*`, `rejects_osv_http_redirects_without_following`, `rejects_epss_and_kev_redirects`, and `is_loopback_http_uses_strict_uri_host_matching` in `uirapia-sca`. |
| **Terminal & Prompt Injection (`CWE-150`, `CWE-94`)** | `sanitize_snippet` removes ANSI escapes and Unicode BiDi overrides (`U+202A..U+202E`, `U+2066..U+2069`), `redact_secret` masks secrets, and `wrap_untrusted_snippet` fences MCP outputs. | `prop_sanitize_snippet_*` + `fuzz_lsp_and_mcp` + `mcp` unit/CLI integration tests. |
