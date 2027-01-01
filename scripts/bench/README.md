# Uirapia Reproducible Benchmark Harness

<!-- SPDX-License-Identifier: Apache-2.0 -->

`run_benchmarks.py` reproduces the empirical benchmarks published in
[`docs/explanation/benchmarks-and-comparison.md`](../../docs/explanation/benchmarks-and-comparison.md).

## Requirements

- Python 3.10+ (standard library only — zero third-party packages).
- Linux host with `/usr/bin/time` (`time -v` RSS reporting), `git`, `zstd`, and `docker` (for the `oci` suite).
- A compiled release binary (`cargo build --release -p uirapia`).
- Trivy installed locally (default `~/.local/bin/trivy`, override via `--trivy-bin`).
- Sufficient real-disk space under `--work-dir` (default `/var/tmp/uirapia-bench-work`, never RAM-backed `/tmp`).

## Usage

```bash
# Run individual suites incrementally
python3 scripts/bench/run_benchmarks.py --suite tools
python3 scripts/bench/run_benchmarks.py --suite fetch
python3 scripts/bench/run_benchmarks.py --suite corpus
python3 scripts/bench/run_benchmarks.py --suite flagship
python3 scripts/bench/run_benchmarks.py --suite modern
python3 scripts/bench/run_benchmarks.py --suite mega
python3 scripts/bench/run_benchmarks.py --suite oci
python3 scripts/bench/run_benchmarks.py --suite features

# Or run every suite end-to-end
python3 scripts/bench/run_benchmarks.py --suite all --runs 3
```

Structured JSON outputs are written to `<work-dir>/results/{tools,repos,corpus,flagship,extra_flagship,modern,mega,oci,features}.json`.

## Methodology Notes

- Every timed invocation performs `1` warmup run followed by `N` timed runs (`--runs 3` by default), recording high-resolution `time.perf_counter()` wall-clock duration and `/usr/bin/time -v` `Maximum resident set size (kbytes)` (converted to binary `MiB = KiB / 1024`).
- External competitors are downloaded into `<work-dir>/bin/` without modifying system binaries, verified against pinned `SHA-256` digests (both on download and when reusing cached files/archives):
  - `OpenGrep v2.2.0` (`opengrep-rules` pinned to commit `f1d2b562b414783763fd02a6ed2736eaed622efa`, symlinks skipped during clean copy)
  - `Trivy v0.77.0` (vulnerability + Java DBs pre-warmed prior to timing)
  - `Gitleaks v8.30.1`
  - `OSV-Scanner v2.8.1`
  - `TruffleHog v3.101.0` (`--no-verification --no-update` for offline fairness)
  - `Syft v1.58.0` (for `CycloneDX 1.6` SBOM comparison)
- OCI benchmark base images in `OCI_IMAGES` are pinned by immutable `@sha256:` manifest digests, and tar extraction/manifest reads enforce strict path, member-count, and cumulative byte limits.
- Staged `testdata/corpus` materializes `assembled_pem`, `assembled_lockfile`, and minimal valid OCI `.tar` archives inside `<work-dir>/` so no literal private keys or vulnerable lockfiles are committed to Git.
- Every subprocess call uses explicit `argv` arrays (`shell=False`).
