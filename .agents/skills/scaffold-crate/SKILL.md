---
name: scaffold-crate
description: "Scaffolds a new modular Rust crate in crates/ inheriting Uirapia workspace lints and Apache-2.0 headers. Use when adding a new workspace member approved by an ADR."
license: Apache-2.0
---

# Scaffold a Uirapia Workspace Crate

## Steps

1. Confirm an accepted ADR in `docs/adr/` justifies creating a new crate rather than a module inside an existing crate (when splitting an existing monolith into submodules, use [rust-refactor-and-api-evolution](../rust-refactor-and-api-evolution/SKILL.md) instead).
2. Create `crates/uirapia-<name>/Cargo.toml` starting with `# SPDX-License-Identifier: Apache-2.0`, inheriting `.workspace = true` metadata (`version`, `edition`, `rust-version`, `license`, `repository`, `publish`) and `[lints] workspace = true`.
3. Create `crates/uirapia-<name>/src/lib.rs` starting with `// SPDX-License-Identifier: Apache-2.0` and a `//!` crate-level doc comment stating invariants and boundaries.
4. Default internal helpers to module-private or `pub(crate)`; expose minimal `pub` types.
5. Register `"crates/uirapia-<name>"` in root `Cargo.toml` `members` and `[workspace.dependencies]`.
6. Verify with `cargo xtask verify`.
