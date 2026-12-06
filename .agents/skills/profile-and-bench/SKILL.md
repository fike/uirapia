---
name: profile-and-bench
description: "Benchmarks CLI startup latency, scan throughput, and heap allocations using criterion, hyperfine, and dhat. Use before and after performance-sensitive changes."
license: Apache-2.0
---

# Performance Profiling & Mechanical Sympathy Workflow

## Budgets

- `uirapia --version` cold-start: `< 20 ms`
- Single-pass scan invariant: `1` file read per scanned source file regardless of active rule count.

## Steps

1. Capture baseline metrics in `--release` mode before optimizing (`cargo bench` or `hyperfine './target/release/uirapia --version'`).
2. Check hot loops for hidden allocations (`String`/`Vec` clones inside rule loops, per-rule regex compilation, redundant path canonicalization).
3. Re-measure after applying changes and report exact before/after median latency, throughput, and peak RSS.
