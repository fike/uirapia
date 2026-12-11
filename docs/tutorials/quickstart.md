# Quickstart Tutorial: First Scan, Live OSV Sync & Baseline Suppression

<!-- SPDX-License-Identifier: Apache-2.0 -->

This tutorial walks through building `uirapia` from source, scanning a repository offline, synchronizing live `OSV.dev` dependency advisories, and suppressing reviewed findings with an **OpenVEX**-style baseline.

## 1. Install `uirapia`

```bash
# Shell installer (Linux & macOS x86_64/ARM64 — verifies SHA256SUMS.txt):
curl -fsSL https://raw.githubusercontent.com/fike/uirapia/main/install.sh | sh

# Or from crates.io:
cargo install uirapia

# Or from a local checkout:
cargo build --release -p uirapia
./target/release/uirapia --version
```

## 2. Initialize Project Configuration (`uirapia.toml`)

Inside your target repository:

```bash
# Creates uirapia.toml and (with --agents) installs the 4 Apache-2.0 AppSec skills
uirapia init --agents
```

`uirapia.toml` configures default thresholds and excluded paths:

```toml
[scan]
fail_on = "high"
max_file_bytes = 4194304
max_history_commits = 500
exclude = ["testdata/corpus"]
```

## 3. Run an Offline Scan

```bash
# Human-readable terminal output (findings on stdout, summary on stderr)
uirapia scan .

# Incremental scan restricted to files modified relative to main
uirapia scan . --diff origin/main

# Stream Git commit history (last 500 commits by default) to catch deleted secrets
uirapia scan . --git-history

# Audit every commit inside a pull request range (`origin/main..HEAD`)
uirapia scan . --diff origin/main --git-history --max-commits 0
```

Exit codes are deterministic for CI/CD scripts:
- `0`: No active findings at or above `--fail-on`
- `1`: One or more findings met or exceeded `--fail-on`
- `2`: Invalid CLI flag or configuration/input file
- `3`: Unexpected internal I/O or engine error

## 4. Synchronize Live `OSV.dev`, `FIRST.org EPSS`, and `CISA KEV` Advisories (Optional)

`uirapia scan` never makes network requests. When you want fresh vulnerability and exploitability telemetry (`epss`, `epss_percentile`, and `CISA KEV` flags) for your lockfiles (`Cargo.lock`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `requirements*.txt`, `poetry.lock`, `uv.lock`, `go.mod`, `pom.xml`, `build.gradle`, `composer.lock`, `conanfile.txt`, `vcpkg.json`, `Gemfile.lock`):

```bash
# Queries OSV.dev + FIRST.org EPSS + CISA KEV over HTTPS and writes .uirapia-advisories.json
# (Pass --no-enrich to query OSV.dev alone)
uirapia advisories sync .

# Subsequent offline scans automatically load .uirapia-advisories.json
# and compute import reachability (`reachable: true` vs `false`)
uirapia scan . --format json
```

## 5. Triage & Suppress False Positives or Accepted Risks (`--baseline`)

Each finding carries a stable `SHA-256` fingerprint (`uirapia/v1` in SARIF `partialFingerprints`). Create `.uirapia-baseline.json` in the repository root (auto-discovered on every scan):

```json
{
  "entries": [
    {
      "fingerprint": "0123456789abcdef0123456789abcdef",
      "rule_id": "UIRAPIA-GO-003",
      "status": "not_affected",
      "justification": "MD5 is used exclusively for non-cryptographic metric shard routing."
    }
  ]
}
```

Re-running `uirapia scan .` suppresses matching fingerprints and reports the suppressed count on `stderr`.

## 6. Generate CycloneDX 1.6 SBOMs & OpenVEX v0.2.0 Statements

Emit an `O(L)` lockfile-only `CycloneDX 1.6` SBOM (`0` exit code), embed reachability-backed VEX triage (`--with-vex`), or export standard `OpenVEX v0.2.0` JSON-LD directly usable as `--baseline`:

```bash
# Fast CycloneDX 1.6 software inventory (no vulnerability scan overhead)
uirapia sbom . --output bom.cdx.json

# CycloneDX 1.6 SBOM + reachable VEX analysis (`not_affected` vs `in_triage`)
uirapia sbom . --with-vex --output bom-vex.cdx.json

# Standard OpenVEX v0.2.0 JSON-LD document usable directly in `--baseline`
uirapia scan . --format openvex > triage.openvex.json
uirapia scan . --baseline triage.openvex.json
```

## 7. Inspect OCI / Docker Container Archives Without Docker (`uirapia image`)

Stream `.tar`, `.tar.gz`, or `.tar.zst` archives exported by `docker save` or `podman save` without a Docker daemon or disk extraction:

```bash
docker save alpine:3.20 | zstd -1 -o alpine.tar.zst
uirapia image alpine.tar.zst --fail-on high

# Generate a combined OS + app CycloneDX 1.6 SBOM or sync live OSV.dev image advisories
uirapia sbom --image alpine.tar.zst --format cyclonedx --with-vex --output alpine.cdx.json
uirapia advisories sync --image alpine.tar.zst
```
