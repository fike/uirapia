---
name: curate-rule-corpus
description: "Curates and validates paired safe/unsafe vulnerability corpus fixtures and ground-truth manifests under testdata/corpus/, including sanitized legacy/Horusec imports. Use when adding rules, fixing FP/FN defects, or expanding benchmarks."
license: Apache-2.0
---

# Curate & Validate Detection Rule Corpus Fixtures

<!-- SPDX-License-Identifier: Apache-2.0 -->

## Steps

1. Place paired fixtures under `testdata/corpus/<domain>/<case-name>/`:
   - Positive fixture(s) (`unsafe.*`) exercising the vulnerable pattern at exact 1-based line positions.
   - Negative fixture(s) (`safe.*`) proving idiomatic safe code produces **zero** false positives (`0 FP` gate in `cargo xtask release-check`).
2. Create or update `expected.findings.json` in the case directory with `license: "Apache-2.0"`, `expected_findings` (exact `file`, 1-based `line`, and valid `CWE-*` ID), and negative `must_not_flag_lines` so both precision and recall are verified automatically.
3. **Legacy / Horusec Imports:** When extracting samples from legacy repositories, exclude oversized binary blobs (`*.elf`, `*.pe`, `*.perf` > 64 KB)—synthesize minimal magic-byte headers in unit/adversarial tests instead—and preserve Apache-2.0 attribution in `NOTICE`.
4. **Static Secret & Lockfile Fixture Hygiene (`#240`, `#327`):** Avoid committing literal provider tokens, PEM blocks, or literal vulnerable lockfiles into static `testdata/corpus/` files when they trigger diff-level secret policies (e.g., Sumex secret scanning) or recursive supply-chain scanners (e.g., OpenSSF Scorecard OSV-Scanner and GitHub Dependency Graph). Template PEM blocks with `scan_mode: "assembled_pem"` and lockfiles as `*.tmpl` (e.g., `Cargo.lock.tmpl`) with `scan_mode: "assembled_lockfile"`, reconstructing real filenames only in temporary directories or in-memory test inputs.
5. Validate manifests and workspace parity:
   ```bash
   python3 .agents/skills/curate-rule-corpus/scripts/curate_corpus.py
   cargo test --workspace
   cargo xtask release-check
   ```
