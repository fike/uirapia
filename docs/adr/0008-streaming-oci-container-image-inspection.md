<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR 0008: Streaming OCI Container Image Inspection (`uirapia image`)

- **Status:** Accepted
- **Date:** 2026-12-10
- **Deciders:** Uirapia maintainers
- **License:** Apache-2.0

## Context

Scanning OCI / Docker container images in traditional AppSec pipelines typically pulls monolithic multi-hundred-megabyte scanners (e.g., Trivy `169 MiB` + `~700 MB` DB), invokes root-privileged Docker daemons, or extracts gigabytes of untrusted layer tarballs onto local scratch disks—reintroducing Tar-Slip path traversal risks, symlink escapes, slow disk I/O, and large heap spikes.

Uirapia's **ADR 0003** mandates keeping static artifact analyzers inside the compact `< 20 MiB` Rust 2024 core binary (`#![forbid(unsafe_code)]`) with bounded streaming memory and zero external container daemons. Meanwhile, modern `docker save` (Docker 25+ containerd image store) and BuildKit/Podman OCI archives frequently store raw/compressed blobs under `blobs/sha256/*` **before** `manifest.json` or nested `index.json` manifests appear at the end of the outer tar stream, and encode layer layers in `.tar`, `.tar.gz` (`gzip`), or `.tar.zst` (`zstd`).

## Considered Alternatives

1. **Extract layers to temporary directories (`std::fs`) or shell out to `docker` / `tar` / `zstd`:** Breaks daemonless/rootless environments, creates Tar-Slip and symlink escape attack surface, wastes disk I/O writing and deleting gigabytes of image assets, and introduces external binary dependencies. Rejected.
2. **Pull `oci-spec` + `tar` + C `zstd-sys` (`libzstd`):** Compiles C FFI (`unsafe`) bindings for `libzstd` and pulls heavy descriptor types across builds. Rejected.
3. **Single-Pass Pure-Rust Streaming Tar/Gzip/Zstd Inspector (`uirapia-sca` + `uirapia-iac`):** Stream-parses `ustar`/GNU/PAX tar entries in memory with strict window/byte caps, summarizes each layer into compact package/whiteout state while scanning candidate text files inline for leaked secrets, resolves manifests/indexes at outer EOF, folds `.wh.` whiteouts in layer order, and evaluates OCI config posture rules (`UIRAPIA-IMG-001..003`). Selected.

## Decision

1. **Dependencies & Rust MSRV:**
   - Reuse **`flate2 = "1.1"`** (already present in `Cargo.lock` via `ureq`) for gzip layers and archives.
   - Add **`ruzstd = "0.9"`** (`MIT`, pure Rust, `#![forbid(unsafe_code)]`, pulls only `twox-hash` `MIT`) for Zstandard (`zstd`) decompression with bounded window allocation (`MAX_ZSTD_WINDOW_BYTES = 32 MiB`), bumping `[workspace.package] rust-version` to `"1.87"`.
2. **Zero-Disk Single-Pass OCI / `docker save` Scanner (`crates/uirapia-sca`):**
   - Implement a pure-Rust bounded `tar_stream` reader (`MAX_TAR_ENTRIES = 100_000`, `MAX_TOTAL_STREAM_BYTES = 8 GiB`) skipping large compiled binaries (`> 2 MiB` / non-manifest ELF/blobs) directly in the stream without heap allocation.
   - Inventory OS packages (`lib/apk/db/installed` for Alpine/Wolfi/Chainguard, `var/lib/dpkg/status` & `status.d/*` for Debian/Ubuntu/Distroless), all 12 application lockfile formats, Python `.dist-info/METADATA`, and Node `node_modules/*/package.json`.
   - Resolve `manifest.json` and nested `index.json` manifests (following tar symlinks safely within archive bounds), fold `.wh.<name>` and `.wh..wh..opq` whiteouts chronologically, and emit unified OS + application `CycloneDX 1.6` SBOMs, `OpenVEX v0.2.0` documents, and `UIRAPIA-SCA-001` findings (plus opt-in `OSV.dev` batch sync via `uirapia advisories sync --image`).
   - Run `uirapia-secrets` inline via visitor callback across every layer so credentials added in earlier layers and deleted via `.wh.` whiteouts remain detected and redacted.
3. **OCI Config Posture Rules (`crates/uirapia-iac`):**
   - Add `UIRAPIA-IMG-001` (root runtime user), `UIRAPIA-IMG-002` (hardcoded secrets in `config.Env` / `history[].created_by`, guarding against official base image `SHA256`/`GPG_KEY` false positives), and `UIRAPIA-IMG-003` (dangerous exposed ports, `LD_PRELOAD`, and `curl|sh`/TLS-bypass build steps), raising built-in coverage from `49` to `52` rules.
4. **CLI & MCP Integration:**
   - Add `uirapia image <ARCHIVE>` (`--format text|json|sarif|cyclonedx|openvex`, `--fail-on`, `--baseline`, `--advisory-db`, `--output`), `uirapia sbom --image <ARCHIVE>`, `uirapia advisories sync --image <ARCHIVE>`, and confined `uirapia_image_scan` in `uirapia mcp`.

## Security & Supply-Chain Consequences

- **Supply Chain (`deny.toml`):** `flate2` (`MIT OR Apache-2.0`) and `ruzstd` + `twox-hash` (`MIT`) comply cleanly with `deny.toml` and preserve `#![forbid(unsafe_code)]`.
- **Threat Model (`docs/security/threat-model.md`):** Zero disk extraction eliminates Tar-Slip and host symlink writes; gzip/zstd window bounds, 8 GiB total stream budget, and per-entry byte caps neutralize archive decompression bombs without holding full images in RAM.
