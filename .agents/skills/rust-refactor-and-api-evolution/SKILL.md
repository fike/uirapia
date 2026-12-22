---
name: rust-refactor-and-api-evolution
description: "Guides pure preparatory Rust refactors, monolith modularization, #[non_exhaustive] and typed-error API evolution, and cross-workspace caller/doc parity. Use before or during structural refactors."
license: Apache-2.0
---

# Safe Rust Refactoring & API Evolution

<!-- SPDX-License-Identifier: Apache-2.0 -->

Use this playbook for structural refactors (such as monolith splits, trait evolution, and `SemVer 1.0` contract hardening).

## Steps

1. **Pure Refactor Isolation (`git revert` Test):** Keep preparatory refactors strictly behavior-preserving and separate from bug fixes or new features per `GOVERNANCE.md`. If reverting the PR would undo unrelated fixes, split it.
2. **Monolith Decomposition & Visibility Discipline:**
   - Split large files (e.g., `lib.rs`, `pipeline.rs`) into cohesive submodules re-exported from a lean `lib.rs` facade.
   - Default helpers to module-private or `pub(crate)`; expose `pub` items only for real cross-crate contracts.
   - Eliminate inverted cross-module imports (e.g., CLI subcommands importing peers instead of a shared context/engine module).
3. **Extensible Public Contracts (`SemVer`):**
   - Add `#[non_exhaustive]` with constructors on evolving public structs/enums.
   - Replace telescoping positional trait parameters (e.g., `McpBackend`) with `#[non_exhaustive]` request/outcome structs.
   - Add `#[serde(default)]` on forward-compatible SBOM, VEX, and JSON DTO fields.
4. **Zero-Dependency Typed Errors:**
   - Replace `Result<_, String>` error-string matching with crate-local `std::error::Error` enums (`Display` + `Error` + `From`) so CLI exit-code mapping matches programmatically.
   - Do **not** add new error crates (`thiserror`, `anyhow`, etc.) without an accepted ADR in `docs/adr/`.
5. **Phase 0 Concurrency, I/O & Hot-Path Invariants:**
   - Never hold a `MutexGuard` across disk/network I/O or Tree-sitter query compilation; always drop `MutexGuard` before `Condvar::notify_one`.
   - Use `uirapia-core` bounded regular-file readers and `create_dir_all_no_symlink` / `safe_write_file_atomic_no_symlink` instead of raw `fs::read_to_string`/`fs::write` on untrusted workspace paths.
   - Preserve single-pass $O(F + R)$ traversal, zero-alloc per-file dispatch, zero plaintext secret leaks (including test assertion messages), and the `< 20 MiB` release binary budget (`18.5 MiB` warning).
6. **Caller, Fuzz & Doc Parity:**
   - Update every caller across `crates/`, `fuzz/fuzz_targets/`, and `xtask/`.
   - Keep `///` / `//!` `rustdoc` comments and runnable doc-tests current on modified public APIs.
   - Verify with `cargo xtask verify` (plus `cargo semver-checks` when installed and `cargo build --release -p uirapia` size check).
