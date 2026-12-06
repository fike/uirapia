---
name: migrate-horusec-corpus
description: "Extracts, sanitizes, and annotates vulnerability fixtures from legacy Horusec repositories into testdata/corpus/ with ground-truth CWE/line manifests. Use when expanding benchmark fixtures."
license: Apache-2.0
---

# Migrate & Annotate Vulnerability Corpus Fixtures

## Steps

1. Inspect candidate vulnerable samples (e.g., `<path-to-horusec-examples-vulnerabilities>`) and **exclude oversized binary blobs** (`*.elf`, `*.pe`, `*.perf` > 64 KB)—synthesize minimal magic-byte headers in unit/adversarial tests instead.
2. Run or extend [curate_corpus.py](./scripts/curate_corpus.py) to copy clean source samples into `testdata/corpus/<language>/<case-name>/` while preserving Apache-2.0 attribution (`NOTICE`).
3. Create `expected.findings.json` in each case directory listing expected `cwe`, `severity`, `file`, `line`, and negative `must_not_flag_lines` so precision and recall are both measured automatically.
4. Verify corpus integrity via `cargo test --workspace`.
