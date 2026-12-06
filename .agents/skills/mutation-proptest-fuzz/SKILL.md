---
name: mutation-proptest-fuzz
description: "Applies property-based testing (proptest), snapshot testing (insta), fuzzing, and mutation testing (cargo-mutants) to eliminate superficial coverage. Use when hardening core crates."
license: Apache-2.0
---

# Property-Based, Fuzz & Mutation Testing Workflow

## Steps

1. Identify pure/critical functions in target crates (binary classification, UTF-8/UTF-16 line-column mapping, AST fingerprinting, reachability, SARIF deduplication).
2. Write property tests covering edge cases that broke legacy scanners:
   - `0..=3` byte buffers, missing trailing `\n`, multi-byte UTF-8 runes, UTF-16 LE/BE BOMs, NUL bytes, and symlink cycles.
3. Run standard workspace tests:
   `cargo test --workspace`
4. When `cargo-mutants` is installed, run targeted mutation analysis on changed files:
   `cargo mutants -f <path/to/changed_file.rs>`
5. For any surviving mutant (excluding pure logging/display glue), add an assertion that kills the mutant—never weaken production invariants.
