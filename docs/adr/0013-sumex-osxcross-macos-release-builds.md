# ADR 0013: Sumex `osxcross` Cross-Build Worker for macOS Release Binaries

<!-- SPDX-License-Identifier: Apache-2.0 -->

- **Status:** Accepted
- **Date:** 2026-12-17
- **License:** Apache-2.0

## Context

In the [`v0.3.0` Release Binaries run (`50026773090`)](https://github.com/fike/uirapia/actions/runs/50026773090) triggered by [`.github/workflows/release.yml`](https://github.com/fike/uirapia/blob/main/.github/workflows/release.yml), GitHub-hosted Linux and Windows runners built all four non-macOS targets rapidly (`aarch64-unknown-linux-gnu` in `1m02s`, `x86_64-unknown-linux-gnu` in `1m26s`, `aarch64-pc-windows-msvc` in `3m01s`, and `x86_64-pc-windows-msvc` in `3m02s`). However, requesting two parallel `macos-15` runners queued `Build (aarch64-apple-darwin)` for **~9 minutes** due to GitHub Actions macOS ARM64 runner capacity limits (`total workflow duration ~12+ minutes`), delaying checksum aggregation, SLSA Build Provenance, Sigstore Cosign signing, and release publication.

Cross-compiling Uirapia for `aarch64-apple-darwin` and `x86_64-apple-darwin` cannot rely on pure-Rust target specs alone because workspace dependencies include native C/C++ and assembly (`ring` and 11 `tree-sitter` language grammars) compiled by `cc-rs`, which require an authentic Apple macOS SDK (`MacOSX*.sdk`) and Darwin-targeting Clang/LLVM wrappers (`osxcross`). At the same time, Apple's Xcode Software License Agreement prohibits redistributing `MacOSX.sdk` inside public Git repositories, public Docker registries, or public GitHub Actions caches.

## Considered Alternatives

1. **Keep dual `macos-15` jobs in `.github/workflows/release.yml`:** Zero new automation, but preserves 9–15+ minute unpredictable GitHub macOS queue delays on every release tag and consumes scarce macOS runner minutes.
2. **Consolidate both macOS targets into one single `macos-15` job:** Halves GitHub macOS concurrency demand (1 runner instead of 2), but still suffers GitHub `macos-15` queue contention and slower hosted hardware (~5–15 minutes).
3. **Use `cargo-zigbuild` without Apple SDK headers:** Eliminates `osxcross` setup in simple pure-C builds, but still requires an Apple SDK sysroot for Darwin framework/system headers needed cleanly across `ring` / C++ standard headers and introduces an external host build tool dependency rather than standard `osxcross` Clang wrappers already available in Linux CI containers.
4. **Private Linux Sumex `osxcross` + `MacOSX.sdk` worker (`cargo xtask release-macos`) paired with slim GitHub Linux/Windows SLSA L3 `release.yml` *(Selected)*:** Offloads routine `aarch64-apple-darwin` and `x86_64-apple-darwin` cross-builds to the maintainer's Linux Sumex worker (zero macOS queue latency, no Apple SDK in Git), while keeping GitHub Actions fast for the 4 Linux/Windows targets (`~3m`) plus an opt-in `workflow_dispatch` `include_macos=true` emergency fallback on a single `macos-15` runner.

## Decision

Adopt a **Two-Plane Release Publication Architecture**:

1. **Zero-Dependency `cargo xtask release-macos` (`xtask/src/release_macos.rs`):**
   - Resolves `osxcross` wrappers (`oa64-clang` / `o64-clang` or triple-prefixed `*-apple-darwin*-clang`, `clang++`, and `*-ar` / `llvm-ar`) from `--osxcross-root` (`OSXCROSS_ROOT`, default `/opt/osxcross`) and an existing private `MacOSX*.sdk` directory (`--sdk-root` / `SDKROOT`).
   - Cross-compiles `uirapia` (`--release --locked --target <aarch64|x86_64>-apple-darwin`) strictly via explicit `std::process::Command` argument arrays (zero `sh -c` shell interpolation).
   - Verifies each binary is a regular non-symlink file, stays strictly under `20 MiB` (`release_check::MAX_RELEASE_BINARY_BYTES`), starts with a thin 64-bit little-endian **Mach-O magic header** (`0xcffaedfe`, rejecting `0xcafebabe`, ELF, or short files) matching the expected `cputype` (`ARM64` `0x0100000c` or `x86_64` `0x01000007`), packages with `COPYFILE_DISABLE=1`, verifies SHA-256 checksums and rejects symlinks on `--upload-only`, and uses race-safe `gh release view -> upload` / `create || (view && upload)` coordination.
   - Stages `{uirapia,LICENSE,NOTICE,README.md}` into `uirapia-<tag>-<target>.tar.gz` under repository-confined `dist/macos/` (`CWE-22` / symlink rejection), writes a deterministic **`SHA256SUMS.macos.txt`** manifest, optionally signs with keyless/keyed Sigstore Cosign (`--sign` -> `SHA256SUMS.macos.txt.sigstore.json`), and uploads assets via `gh release upload --clobber` (`--upload` / `--upload-only`).

2. **Sumex Execution Plane (`.sumex/pipeline.ts` — `stage: "release"`):**
   - Add `cross-build-macos` (`depends_on: ["release-check"]`, `cache_policy: "disabled"`, `outputs: ["dist/macos/**/*"]`, `env_allowlist: ["CARGO_TARGET_DIR", "OSXCROSS_ROOT", "SDKROOT", "UIRAPIA_RELEASE_TAG"]`) running `cargo xtask release-macos --target all`.
   - Add `publish-macos-release` (`stage: "release"`, `isolation: "ephemeral_vm"`, `depends_on: ["cross-build-macos"]`, `cache_policy: "disabled"`, `env_allowlist: ["CARGO_TARGET_DIR", "UIRAPIA_RELEASE_TAG", "GH_TOKEN"]`) running `cargo xtask release-macos --target all --upload-only`, satisfying `UIRAPIA-SUMEX-001..004`.

3. **GitHub Actions OIDC Release Plane (`.github/workflows/release.yml`):**
   - Tag pushes (`v*`) build only the 4 fast Linux/Windows targets (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc`), compute `SHA256SUMS.txt`, generate GitHub `actions/attest-build-provenance` (SLSA Build Provenance), sign `SHA256SUMS.txt` via keyless Cosign (`SHA256SUMS.txt.sigstore.json` with Rekor v2 failover), and publish/upload to GitHub Releases.
   - Retain an explicit `workflow_dispatch` boolean input `include_macos` (default `false`) triggering a consolidated sequential `build-macos-fallback` job on a single `macos-15` runner whenever the Sumex `osxcross` worker is unavailable.

4. **Race-Free Checksum Manifest & Installer Fallback (`install.sh`):**
   - Because GitHub's `publish` job and Sumex's `publish-macos-release` run concurrently after a `v*` tag push, overwriting `SHA256SUMS.txt` from two places would race or invalidate `SHA256SUMS.txt.sigstore.json`. Separating checksum manifests (`SHA256SUMS.txt` from GitHub Actions, `SHA256SUMS.macos.txt` from Sumex) eliminates write races completely.
   - `install.sh` checks `SHA256SUMS.txt` first (preserving backward compatibility with `v0.1.0`–`v0.3.0` and `include_macos=true` fallback runs) and falls back automatically to `SHA256SUMS.macos.txt` when running on `Darwin` (`macOS`) if the archive entry is absent from `SHA256SUMS.txt`.

## Consequences

- **Positive:**
  - Eliminates GitHub Actions ~9–15 minute `macos-15` runner queues during routine releases without losing Linux/Windows release speed (~3m total on GitHub).
  - Keeps `xtask/Cargo.toml` at **0 external dependencies**, `#![forbid(unsafe_code)]`, and `deny.toml` 100% Apache-2.0.
  - Preserves an instant one-click GitHub `workflow_dispatch` emergency fallback (`include_macos=true`) if the local Sumex worker is offline.
- **Trade-offs / Risks:**
  - Because `actions/attest-build-provenance` only attests artifacts built inside GitHub Actions workflows, Linux/Windows tarballs/zips carry GitHub SLSA Build Provenance + `SHA256SUMS.txt.sigstore.json`, whereas Sumex-built macOS tarballs verify against `SHA256SUMS.macos.txt` (and optional `SHA256SUMS.macos.txt.sigstore.json` / Sumex SLSA v1 run provenance) unless built via `include_macos=true`. Docs must state this distinction honestly without overclaiming GitHub SLSA attestations for off-GitHub builds.
  - `osxcross` builds cross-compile on Linux without running Apple's runtime unit suite; release validation on `main` (`cargo xtask release-check`) and optional native smoke checks (`include_macos=true` when needed) continue guarding runtime behavior.
- **Security & License Impact:**
  - Zero Apple SDK headers/libraries are ever stored in Git, `crates/`, container recipes published to external registries, or public CI caches (honoring Apple Xcode EULA).
  - `--out-dir` rejects path traversal (`..`) and symlinks (`CWE-22` / `CWE-59`), Mach-O 64-bit magic validation catches accidental host ELF packaging, and `.sumex/pipeline.ts` isolates `GH_TOKEN` strictly to `stage: "release"` inside `isolation: "ephemeral_vm"` with `cache_policy: "disabled"`.
