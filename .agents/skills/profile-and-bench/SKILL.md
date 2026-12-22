---
name: profile-and-bench
description: "Measures release binary size (<20 MiB), CLI startup latency (hyperfine), scan throughput, and hot-path allocations or lock contention. Use before and after performance-sensitive changes."
license: Apache-2.0
---

# Performance Profiling & Mechanical Sympathy Workflow

<!-- SPDX-License-Identifier: Apache-2.0 -->

## Budgets

- Release binary size (`target/release/uirapia`): `< 20 MiB` hard cap (`18.5 MiB` warning threshold, enforced by `cargo xtask release-check` and CI).
- Preserve root `Cargo.toml` hybrid `[profile.release]` (`opt-level = "z"`, `lto = "fat"`, `panic = "abort"`, keeping hot scanning crates at `opt-level = 3`).
- `uirapia --version` cold-start: `< 20 ms`.
- Incremental `--diff` scan on typical PRs: `< 300 ms`.
- Single-pass scan invariant: `1` file read per scanned source file regardless of active rule count.

## Steps

1. Capture baseline metrics in `--release` mode before optimizing:
   - Binary size: `cargo build --release -p uirapia && ls -lh target/release/uirapia`
   - Startup / scan latency (when `hyperfine` is installed): `hyperfine './target/release/uirapia --version'`
2. Audit hot loops and concurrency boundaries:
   - Avoid per-file heap allocations on dispatch paths (e.g., check ASCII case-insensitive extensions/filenames before allocating with `to_ascii_lowercase()`).
   - Eliminate `String`/`Vec` clones inside rule loops, per-rule regex compilation, and redundant path canonicalization; prefer `regex::bytes` ASCII automata where Unicode classes are unnecessary.
   - Never hold a `MutexGuard` across disk/network I/O or Tree-sitter query compilation; always drop `MutexGuard` before calling `Condvar::notify_one`.
3. Re-measure after applying changes and report exact before/after release binary bytes, median latency, throughput, and peak RSS.
4. Run `cargo xtask verify` (and `cargo xtask release-check` when touching release profiles or size-sensitive dependencies).
