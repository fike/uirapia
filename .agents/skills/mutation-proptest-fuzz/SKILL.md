---
name: mutation-proptest-fuzz
description: "Applies property-based testing (proptest), fuzzing (cargo-fuzz), and mutation testing (cargo-mutants) to eliminate superficial coverage. Use when hardening core crates."
license: Apache-2.0
---

# Property-Based, Fuzz & Mutation Testing Workflow

<!-- SPDX-License-Identifier: Apache-2.0 -->

## Red→Green Bug-Fix Protocol

1. **Reproduce Before Fixing (Red):** Write the smallest unit or E2E test that reproduces the defect and fails before changing production code.
2. **Evaluate the 4-Layer Regression Matrix (Green):** Before closing any bugfix or parser/protocol change, evaluate each applicable layer (or record a concise `N/A` rationale in the PR).
3. **Host Isolation:** Ephemeral Git/filesystem tests must isolate from host `~/.gitconfig`, global hooks, and ambient environment variables (`commit.gpgsign`, `tag.gpgsign`, editor settings).

## 4-Layer Regression Decision Matrix

| Change / Defect Scope | Required Regression Layer |
| :--- | :--- |
| Any functional defect, exit code, or config parity bug | Deterministic **unit test** or **E2E (`crates/uirapia-cli/tests/cli_smoke.rs`)** reproducing the exact defect |
| Parsers, normalizers, version ranges, UTF-8/UTF-16 indices, JSONC, or fingerprints | **`proptest`** invariants (line-shift invariance, 1:1 `\n` preservation, disjoint interval ordering, secret fingerprint injectivity & non-leakage, `0..=3` byte / CRLF / multibyte / BOM inputs) |
| False positive (FP) or false negative (FN) in SAST, Secrets, or IaC/MCP rules | Paired **`safe` + `unsafe` fixtures** in `testdata/corpus/` enforcing the `0 FP` gate in `cargo xtask release-check` |
| Untrusted external input boundary (lockfiles, OSV/CVSS, SARIF, VEX, CycloneDX, OCI/tar, JSONC, LSP `didChange`) | Fuzz target input routing in **`fuzz/fuzz_targets/`** (verified via `cargo clippy --manifest-path fuzz/Cargo.toml --bins -- -D warnings`) |
| Critical matching, severity mapping, VEX suppression, or deduplication logic | **`cargo mutants -f <file>`** boundary check (`<` vs `<=`, `>=` vs `>`, guard removal) |

## Fuzz Target Routing

| Subsystem / Input Boundary | Target in `fuzz/fuzz_targets/` |
| :--- | :--- |
| Core text/paths, UTF-16 LSP `didChange` ranges, unquoted secret matching, `.git` history diff parsing | `fuzz_core_text_and_paths.rs` |
| Native C/C++ Tree-sitter SAST parsers (all 10 languages / 11 grammars + custom YAML rules + taint tracking) | `fuzz_sast_tree_sitter.rs` |
| Lockfiles (`bun.lock`, `pnpm`, `yarn`, `Cargo.lock`, `poetry.lock`, `uv.lock`, `requirements*.txt`, `package-lock.json`, `Gemfile.lock`, `composer.lock`, `pom.xml`, `build.gradle`, `go.mod`), origin/provenance classifiers (`OsvQueryEligibility`), `fuzz_oci_provenance_inputs`, OSV/CVSS vectors, `AdvisoryEntry` ranges, JS/TS import reachability, tar layers | `fuzz_lockfiles_and_tar.rs` |
| JSONC / MCP manifests, agent markdown (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `copilot-instructions.md`), K8s/Helm templates, Terraform IaC, Sumex `.sumex/pipeline.ts`, OCI config | `fuzz_iac_and_oci.rs` |
| `SARIF 2.1.0` (`merge_sarif_logs`, `level`), `CycloneDX 1.6`, `OpenVEX v0.2.0`, PURL matching | `fuzz_sarif_vex_sbom.rs` |
| Multi-frame stateful LSP sessions, UTF-16 `didChange`, and MCP JSON-RPC tool dispatch across all 9 tools (`uirapia-lsp`, `uirapia-mcp`) | `fuzz_lsp_and_mcp.rs` |

## Steps

1. Identify pure/critical functions in target crates (binary classification, UTF-8/UTF-16 line-column mapping, AST fingerprinting, reachability, SARIF deduplication).
2. Write property tests covering edge cases that broke legacy scanners:
   - `0..=3` byte buffers, missing trailing `\n`, multi-byte UTF-8 runes, UTF-16 LE/BE BOMs, NUL bytes, and symlink cycles.
   - Use neutral variable/fixture names and avoid interpolating token-shaped test strings or secret-like identifiers directly into `assert!` / `panic!` failure messages to prevent CodeQL `rust/cleartext-logging` false positives.
3. Run standard workspace tests (includes deterministic stable-Rust replay of curated `fuzz/corpus/<target>/` seeds; scheduled nightly smoke-fuzzing runs in `.github/workflows/fuzz.yml`):
   ```bash
   cargo test --workspace
   # Or run only the fuzz corpus replay suite:
   cargo test -p uirapia --test fuzz_corpus_replay
   ```
4. When `cargo-mutants` is installed, run targeted mutation analysis on changed files (shared settings live in `.cargo/mutants.toml`, excluding `xtask/**`, `fuzz/**`, `tests/**`, and `benches/**`):
   ```bash
   git diff origin/main...HEAD -- crates/ > /tmp/pr.diff
   cargo mutants --in-diff /tmp/pr.diff --no-shuffle
   # Or target a single file:
   cargo mutants -f <path/to/changed_file.rs>
   ```
5. For any surviving mutant (excluding pure logging/display glue), add an assertion that kills the mutant—never weaken production invariants.
