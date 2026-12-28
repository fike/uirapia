# Releases, Pre-Built Binaries & Changelog

<!-- SPDX-License-Identifier: Apache-2.0 -->

This reference tracks every published release of **Uirapia**, pre-built cross-platform binaries with `SHA-256` verification, cryptographic attestations, and release notes synchronized with [`CHANGELOG.md`](https://github.com/fike/uirapia/blob/main/CHANGELOG.md).

## 1. Published Versions

| Version | Release Date | Status | Built-in Rules | Distribution Channels | Checksums & Signatures |
| :--- | :--- | :--- | ---: | :--- | :--- |
| **[`v0.4.0`](https://github.com/fike/uirapia/releases/tag/v0.4.0)** | `2026-12-27` | **Latest Stable** | `58` (`29` SAST + YAML packs, `4` Secrets, `1` SCA, `24` IaC/Cloud/OCI/CI/MCP) | [GitHub Releases](https://github.com/fike/uirapia/releases/tag/v0.4.0) · [`crates.io`](https://crates.io/crates/uirapia) · `install.sh` | [`SHA256SUMS.txt`](https://github.com/fike/uirapia/releases/download/v0.4.0/SHA256SUMS.txt) · [`Sigstore`](https://github.com/fike/uirapia/releases/download/v0.4.0/SHA256SUMS.txt.sigstore.json) |
| **[`v0.3.0`](https://github.com/fike/uirapia/releases/tag/v0.3.0)** | `2026-12-17` | Published | `56` (`27` SAST + YAML packs, `4` Secrets, `1` SCA, `24` IaC/Cloud/OCI/CI/MCP) | [GitHub Releases](https://github.com/fike/uirapia/releases/tag/v0.3.0) · [`crates.io`](https://crates.io/crates/uirapia) · `install.sh` | [`SHA256SUMS.txt`](https://github.com/fike/uirapia/releases/download/v0.3.0/SHA256SUMS.txt) · [`Sigstore`](https://github.com/fike/uirapia/releases/download/v0.3.0/SHA256SUMS.txt.sigstore.json) |
| **[`v0.2.1`](https://github.com/fike/uirapia/releases/tag/v0.2.1)** | `2026-12-12` | Published | `52` (`27` SAST + YAML packs, `4` Secrets, `1` SCA, `20` IaC/Cloud/OCI/MCP) | [GitHub Releases](https://github.com/fike/uirapia/releases/tag/v0.2.1) · [`crates.io`](https://crates.io/crates/uirapia) · `install.sh` | [`SHA256SUMS.txt`](https://github.com/fike/uirapia/releases/download/v0.2.1/SHA256SUMS.txt) · [`Sigstore`](https://github.com/fike/uirapia/releases/download/v0.2.1/SHA256SUMS.txt.sigstore.json) |
| **[`v0.2.0`](https://github.com/fike/uirapia/releases/tag/v0.2.0)** | `2026-12-11` | Published | `52` (`27` SAST + YAML packs, `4` Secrets, `1` SCA, `20` IaC/Cloud/OCI/MCP) | [GitHub Releases](https://github.com/fike/uirapia/releases/tag/v0.2.0) · [`crates.io`](https://crates.io/crates/uirapia) · `install.sh` | [`SHA256SUMS.txt`](https://github.com/fike/uirapia/releases/download/v0.2.0/SHA256SUMS.txt) · [`Sigstore`](https://github.com/fike/uirapia/releases/download/v0.2.0/SHA256SUMS.txt.sigstore.json) |
| **[`v0.1.0`](https://github.com/fike/uirapia/releases/tag/v0.1.0)** | `2026-12-06` | Published | `39` (`27` SAST, `4` Secrets, `1` SCA, `7` IaC/MCP) | [GitHub Releases](https://github.com/fike/uirapia/releases/tag/v0.1.0) · [`crates.io`](https://crates.io/crates/uirapia) · `install.sh` | [`SHA256SUMS.txt`](https://github.com/fike/uirapia/releases/download/v0.1.0/SHA256SUMS.txt) |

## 2. Pre-Built Archives (`v0.4.0`)

Every tagged release publishes 6 target archives. Per [ADR 0013](../adr/0013-sumex-osxcross-macos-release-builds.md), [`.github/workflows/release.yml`](https://github.com/fike/uirapia/blob/main/.github/workflows/release.yml) builds Linux and Windows binaries on GitHub Actions (`SHA256SUMS.txt` + GitHub SLSA Build Provenance + Sigstore Cosign), while macOS (`aarch64-apple-darwin`, `x86_64-apple-darwin`) archives are cross-built on the private Sumex `osxcross` worker (`cargo xtask release-macos`, indexed in `SHA256SUMS.macos.txt`), with `workflow_dispatch` `include_macos=true` retained as an emergency GitHub `macos-15` fallback (`v0.1.0`–`v0.4.0` include all 6 targets inside `SHA256SUMS.txt`—`v0.4.0` via the `include_macos=true` fallback):

| Platform | Architecture | Rust Target Triple | Archive |
| :--- | :--- | :--- | :--- |
| **Linux** | `x86_64` (`AMD64`) | `x86_64-unknown-linux-gnu` | [`uirapia-v0.4.0-x86_64-unknown-linux-gnu.tar.gz`](https://github.com/fike/uirapia/releases/download/v0.4.0/uirapia-v0.4.0-x86_64-unknown-linux-gnu.tar.gz) |
| **Linux** | `ARM64` (`AArch64`) | `aarch64-unknown-linux-gnu` | [`uirapia-v0.4.0-aarch64-unknown-linux-gnu.tar.gz`](https://github.com/fike/uirapia/releases/download/v0.4.0/uirapia-v0.4.0-aarch64-unknown-linux-gnu.tar.gz) |
| **macOS** | `ARM64` (`Apple Silicon`) | `aarch64-apple-darwin` | [`uirapia-v0.4.0-aarch64-apple-darwin.tar.gz`](https://github.com/fike/uirapia/releases/download/v0.4.0/uirapia-v0.4.0-aarch64-apple-darwin.tar.gz) |
| **macOS** | `x86_64` (`Intel`) | `x86_64-apple-darwin` | [`uirapia-v0.4.0-x86_64-apple-darwin.tar.gz`](https://github.com/fike/uirapia/releases/download/v0.4.0/uirapia-v0.4.0-x86_64-apple-darwin.tar.gz) |
| **Windows** | `x86_64` (`AMD64`) | `x86_64-pc-windows-msvc` | [`uirapia-v0.4.0-x86_64-pc-windows-msvc.zip`](https://github.com/fike/uirapia/releases/download/v0.4.0/uirapia-v0.4.0-x86_64-pc-windows-msvc.zip) |
| **Windows** | `ARM64` (`AArch64`) | `aarch64-pc-windows-msvc` | [`uirapia-v0.4.0-aarch64-pc-windows-msvc.zip`](https://github.com/fike/uirapia/releases/download/v0.4.0/uirapia-v0.4.0-aarch64-pc-windows-msvc.zip) |

Verify Linux/Windows archives (and `v0.1.0`–`v0.4.0` macOS archives) against [`SHA256SUMS.txt`](https://github.com/fike/uirapia/releases/download/v0.4.0/SHA256SUMS.txt); on macOS releases built via Sumex `osxcross` ([ADR 0013](../adr/0013-sumex-osxcross-macos-release-builds.md)), `install.sh` checks `SHA256SUMS.txt` first and falls back automatically to `SHA256SUMS.macos.txt`:

```bash
curl -fsSLO https://github.com/fike/uirapia/releases/download/v0.4.0/uirapia-v0.4.0-x86_64-unknown-linux-gnu.tar.gz
curl -fsSLO https://github.com/fike/uirapia/releases/download/v0.4.0/SHA256SUMS.txt
sha256sum --check --ignore-missing SHA256SUMS.txt
tar -xzf uirapia-v0.4.0-x86_64-unknown-linux-gnu.tar.gz
sudo install -m 755 uirapia-v0.4.0-x86_64-unknown-linux-gnu/uirapia /usr/local/bin/uirapia
```

### Cryptographic Signature & SLSA Build Provenance Verification (`v0.2.0+`)

Releases signed by [`.github/workflows/release.yml`](https://github.com/fike/uirapia/blob/main/.github/workflows/release.yml) publish two independent keyless OIDC proofs (no long-lived signing keys; see [Artifact & Release Integrity](../explanation/appsec-concepts-and-glossary.md#33-keyless-sigstore-cosign-rekor-v2-and-slsa-build-provenance)):
1. **GitHub SLSA Build Provenance (`actions/attest-build-provenance`):** Attests the **4 Linux/Windows target archives** built by `release.yml` on tag pushes (or all **6** targets for `v0.2.0`–`v0.4.0` and `workflow_dispatch` runs with `include_macos=true`); macOS archives cross-built on the private Sumex `osxcross` worker verify against `SHA256SUMS.macos.txt` (per [ADR 0013](../adr/0013-sumex-osxcross-macos-release-builds.md)). Pass the downloaded archive filename to `gh attestation verify`.
2. **Sigstore Cosign Bundle (`SHA256SUMS.txt.sigstore.json`):** Signs `SHA256SUMS.txt` itself. For releases signed via Sigstore **Rekor v2** with an RFC 3161 Timestamp Authority (`v0.2.0+` failover), pass `--use-signed-timestamps` (`cosign v2.4+` / `v3`). If a release signs via Rekor v1 without a TSA timestamp, omit `--use-signed-timestamps`.

```bash
# 1. Verify GitHub SLSA Build Provenance attestation for a downloaded release archive
gh attestation verify uirapia-v0.4.0-x86_64-unknown-linux-gnu.tar.gz --repo fike/uirapia

# 2. Verify keyless Sigstore Cosign bundle for SHA256SUMS.txt (pass --use-signed-timestamps for Rekor v2 + TSA bundles)
curl -fsSLO https://github.com/fike/uirapia/releases/download/v0.4.0/SHA256SUMS.txt
curl -fsSLO https://github.com/fike/uirapia/releases/download/v0.4.0/SHA256SUMS.txt.sigstore.json
cosign verify-blob \
  --use-signed-timestamps \
  --bundle SHA256SUMS.txt.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp 'https://github\.com/fike/uirapia/\.github/workflows/release\.yml@refs/tags/v.*' \
  SHA256SUMS.txt
```

### POSIX `PREFIX` / `DESTDIR` Installation, Cargo & Clean Uninstallation

`install.sh` honors standard `PREFIX` (default `$HOME/.local`), `DESTDIR` staging, `--version`, `--dir`, and `--uninstall`:

```bash
# Stage into a package root using standard POSIX variables
DESTDIR=/tmp/pkgroot PREFIX=/usr/local sh install.sh --version v0.4.0

# Remove installed binary cleanly
sh install.sh --uninstall

# Or install / uninstall from crates.io (Rust 1.90+)
cargo install uirapia --locked
cargo uninstall uirapia
```

## 3. Release Notes

### `v0.4.0` (`2026-12-27`) — `SSVC v2.1`, `OASIS CSAF 2.0`, `AIBOM` + `OmniBOR`, Attack Chains & Editorial Docs

- **Compact `CISA Vulnrichment` SSVC Index & Deterministic `SSVC v2.1` / `BOD 26-04` Engine (`#22`, `#23`, [ADR 0014](../adr/0014-compact-cisa-vulnrichment-ssvc-index.md), [ADR 0015](../adr/0015-deterministic-ssvc-v2-1-and-cisa-bod-26-04-engine.md)):**
  - Dual-mode `--vulnrichment-url` sync packing `exploitation`, `automatable`, and `technical_impact` into compact 1-byte `SsvcSignals` inside `.uirapia-advisories.json` while keeping `uirapia scan` offline by default.
  - Pure `O(1)` 36-row CISA SSVC v2.1 evaluation table with `[context]` (`internet_exposed`, `mission_impact`), `CISA BOD 26-04` SLAs (`3 days & forensic triage`, `14 days`, `60 days`, scheduled upgrade), `--fail-on-ssvc <act|attend|track-star>`, and mandatory `vex_justification` when suppressing `Act` findings via `uirapia_triage_vex`.
- **Multi-Source `OASIS CSAF 2.0` (`csaf_vex`) Ingestion & Precedence (`#24`, [ADR 0016](../adr/0016-multi-source-oasis-csaf-2-0-vex-ingestion-and-precedence.md)):**
  - Repeatable `--vex <FILE_OR_DIR>` and strict fail-closed `--ignore-vendor-vex` across `uirapia scan`, `uirapia image`, and `uirapia sbom` (`--with-vex` / `--format openvex`), with concrete `CPE 2.3` parsing, distro isolation, and deterministic precedence (`local_openvex` > `vendor_csaf` > `external_openvex` > `ast_unreachable`).
- **Unified `CycloneDX 1.6` `AIBOM` & `OmniBOR` Identities (`#25`, [ADR 0017](../adr/0017-cyclonedx-1-6-aibom-and-omnibor-artifact-hashes.md)):**
  - Default SBOM + **AIBOM** output with `SHA-256` and `OmniBOR` (`gitoid:blob:sha256`) hashes across lockfiles, agent skills/instructions, AI model configs/weights, streaming OCI layers, and opt-in verified plugins (`--include-plugins`), with redacted `MCP` `services[]` and `--no-aibom` opt-out.
- **Deterministic Multi-Domain Attack-Chain Correlation (`#26`, [ADR 0018](../adr/0018-deterministic-multi-domain-attack-chain-correlation.md)):**
  - Bounded $O(N)$ post-VEX correlation (`UIRAPIA-CHAIN-001..005`) emitted without mutating individual severities, fingerprints, or `SSVC` decisions (opt out via `--no-chains`, `[chains]`, or MCP `include_chains: false`).
- **Two New Rust SAST Rules, Corpus/Fuzz Expansion & Footprint Reduction (`#257`, `#262`, `#289`, `#290`):**
  - Added `UIRAPIA-RS-002` (disabled TLS verification) and `UIRAPIA-RS-003` (hardcoded crypto keys/nonces/IVs), bringing the catalog to **`58` built-in rules** and `testdata/corpus` to **`121/121` exact TP / `0` FP** (`58` fixtures / `23` manifests).
  - Added `fuzz_sast_tree_sitter` (6th fuzz target) with 33 tracked adversarial corpus seeds (`fuzz_corpus_replay`), PR-scoped `cargo mutants --in-diff`, opt-in `--max-line-bytes` / `--slow-files-ms`, and release profile tuning reducing binary size from `19.67 MiB` to **`17.73 MiB`**.
- **Pre-`v0.4.0` Hardening, Non-Specialist Docs & Editorial Blueprint SVGs (`#350`, `#351`–`#372`, `#374`, `#397`–`#399`):**
  - Closed security, reliability, protocol, CI/release, and web accessibility audit items (including `--locked` `fuzz` Clippy, headless Chrome/CDP `build-site --require-browser`, and `publish-crates.yml` tag validation).
  - Added AppSec & SAST 101 primer, persona-based docs routing, *Reading & Fixing Findings* tutorial, `v0.4.0` flag parity across how-to/security guides, and 8 unified Light/Dark Editorial Blueprint SVG diagrams.
  - *`0.3.x -> 0.4.0` migration:* JSON, `SARIF 2.1.0`, `CycloneDX 1.6`, `OpenVEX v0.2.0`, and `uirapia.toml` changes remain additive and backward-compatible; Rust library crate versions bump `0.3 -> 0.4` (`uirapia-core`, `uirapia-sast`, `uirapia-secrets`, `uirapia-sca`, `uirapia-iac`, `uirapia-sarif`, `uirapia-lsp`, `uirapia-mcp`).

### `v0.3.0` (`2026-12-17`) — Polyglot SCA (`bun.lock`), Structural `v2` Fingerprints, Sumex Auditing & Engine Hardening

- **Bounded `bun.lock` JSONC Parser & OSV Range/CVSS Scoring** (`#70`, `#78`, `#79`, `#83`, `#84`, `#87`, `#133`, `#134`, `#136`, `#167`, `#169`, `#194`, `#195`, `#197`–`#199`, `#228`):
  - Zero-dependency `#![forbid(unsafe_code)]` JSONC parser for Bun's text `bun.lock` (`16` lockfile/manifest formats total).
  - Strict `OSV` `affected[].package` and multi-branch interval range matching (`introduced`/`fixed`/`last_affected`/`limit` via adjacent-boundary sweeps).
  - Zero-dependency `CVSS` v3.0/v3.1/v4.0 calculator (`cvss.rs`) with chronological `deb`/`apk` epoch/tilde/revision ordering and prerelease SemVer bounds.
  - Anchored `JS`/`TS` import reachability tokenization and workspace-wide SCA reachability + untracked working-tree auditing during `--diff` scans (`#80`).
- **Structural `uirapia/v2` Fingerprints & Secret/VEX/CycloneDX/SARIF Hardening** (`#85`, `#86`, `#88`, `#89`, `#91`, `#130`, `#138`, `#165`, `#170`, `#193`, `#196`, `#202`, `#203`):
  - Domain-separated `uirapia/v2` structural AST/IaC fingerprints and salted `SHA-256` secret fingerprints with automatic `uirapia/v1` fallback for `v0.2.x` baselines.
  - Unquoted high-entropy `.env`/YAML/dotted secret detection and scrubbing (including escaped secrets in JSONC/JSON).
  - OpenVEX `under_investigation`/`in_triage` findings kept active and blocking, fail-closed full `(type, namespace, name, version)` PURL matching with last-wins precedence, and Baseline/OpenVEX overrides in `CycloneDX 1.6 --with-vex`.
  - SARIF `"none"` mapped to `Severity::Info` and isolated per-driver `runs[]` / rule namespaces in `uirapia merge`.
- **Advisory Cache Freshness CI Gate & `--git-history=auto` Fallback** (`#76`, `#77`, `#135`, `#137`, `#166`, `#168`, `#199`, `#200`, `#201`):
  - Non-silent `stderr` cache-freshness notices, bounded `32 MiB` fail-closed cache loading, structured `advisories_status` metadata in MCP `uirapia_scan`, and `--require-fresh-advisories` / `[advisories]` (fail-closed exit `2`).
  - `<never|auto|always>` modes for `--git-history`, `[scan].git_history`, and MCP `uirapia_scan` (`auto` skips cleanly in `.git`-less CAS sandboxes while preserving strict exit `2` for `always` and `--` path isolation).
- **Sumex Pipeline Auditing (`UIRAPIA-SUMEX-001..004`), Hybrid CI & Governance** (`#57`, `#58`, `#68`, `#74`, `#92`, `#94`, `#95`, `#108`, `#116`, `#139`, `#143`–`#146`, `#172`, `#176`, `#177`, `#204`, `#205`, `#208`, `#209`, `#230`, `#232`):
  - Four built-in Tree-sitter TypeScript rules auditing `.sumex/pipeline.ts` (`52` -> `56` rules).
  - Hybrid Two-Plane Sumex CI DAG (complete CAS inputs, Wave 1 `docs-parity`, `--locked` crate publish, `cargo xtask scorecard-local`).
  - Conflict-free `changelog.d/` fragments (`cargo xtask changelog`), continuous `cargo xtask verify` checks (`check-docs`, `fuzz/` Clippy, live rule-catalog parity), 5-target fuzz harnesses, host-isolated Git test helpers, and Always-Releasable `main` / 4-layer regression / Same-PR Didactic Docs governance (`#206`, `#207`).
- **LSP, MCP, CLI, Core & JSONC Hardening** (`#67`, `#81`, `#82`, `#90`, `#131`, `#132`, `#140`–`#142`, `#171`, `#173`–`#175`, `#192`, `#193`, `#200`, `#203`):
  - LSP 3.17 `TextDocumentSyncOptions`, `textDocument/didSave` (sub-workspace `uirapia.toml` discovery + stale-diagnostic clearing above `max_file_bytes`), bounded incremental `read_lsp_frame`, `CustomRuleSet` caching, lockfile SCA parity, and bounds-checked UTF-16 `didChange` (preserving bare EOF `\r`).
  - Bounded `max_findings`/`offset` pagination in `uirapia_scan`; JSONC / `opencode.json*` / `claude_desktop_config.json` / BOM & escaped-secret redaction in `MCP` auditing.
  - POSIX `--` and exit `0` `--help` across all subcommands, relative non-existent path resolution in `discover_workspace_root`, and `[scan].fail_on` support in `uirapia image`.
  - *`0.2.x -> 0.3.0` migration:* `UirapiaConfig` and `ScanSectionConfig` support `..Default::default()`, while non-`Default` public structs `Finding`, `OpenVexRule`, `AdvisoryEntry`, `AdvisoryVersionRange`, and `McpScanOutcome` require explicit fields or deserialization.

### `v0.2.1` (`2026-12-12`) — Expanded AppSec Agent Pack, Diátaxis & Site Overhaul, and Rekor v2 Failover

- **Site, `mdBook`, Accessibility, Doc Fidelity & Automated Frontend Gates (`#63`):** Fixed `mdBook` SVG lightbox (`#mdbook-content` + `.checkbox-label`), `62.5%` rem scaling and `--mono-font` (`JetBrains Mono`), nested `404.html` & `book.toml` `site-url`, zero-CDN local popover fallback, runnable-only workflow `Copy` targets, responsive chart/`.crate-grid`/single-row `.tablist`/table `<caption>` & ARIA fixes, `/`↔`/docs/` theme sync, `appsec-concepts-and-glossary.md` link & `quickstart.md` live CLI fidelity (with an executable CLI doc test), and hardened `cargo xtask release-check` frontend gates.
- **Expanded AppSec Agent Pack & `init --agents` Subagent Support (`#61`):** Added `uirapia-supply-chain-sbom` and `uirapia-custom-rule-author` skills, upgraded all 4 existing skills and `uirapia-appsec-reviewer.md` to full `v0.2.0` MCP/CLI parity, updated `uirapia init --agents` to install all 6 skills plus `.agents/subagents/uirapia-appsec-reviewer.md`, and synchronized the internal `.agents/` contributor harness.
- **AppSec Documentation Overhaul, Slim `README.md`, Factual Parity & Hardened `release-check` (`#59`):** Added [Modern AppSec Concepts & Glossary](../explanation/appsec-concepts-and-glossary.md) and 3 task-oriented How-To guides (`sbom-openvex-and-sca-triage.md`, `containers-git-history-and-iac.md`, `custom-rules-and-plugins.md`), refocused `quickstart.md`, slimmed `README.md`, synchronized factual references (`rules.md`, `cli.md`, `releases.md`, `SECURITY.md`, `threat-model.md`, `assurance-case.md`, `roadmap.md`, `site/index.html`), and hardened `cargo xtask release-check` with bidirectional rule-catalog equality and cross-doc relative link validation.
- **Sigstore Rekor v2 Release Signing Failover (`#55`):** Hardened `.github/workflows/release.yml` to publish SLSA-attested release archives prior to bundle upload and automatically fail over `cosign sign-blob` to Sigstore's production Rekor v2 transparency log (`log2025-1.rekor.sigstore.dev`) and RFC 3161 Timestamp Authority when Rekor v1 (`rekor.sigstore.dev`) returns upstream HTTP 500 errors.

### `v0.2.0` (`2026-12-11`) — Cloud IaC, Streaming OCI, SBOM/OpenVEX, Custom YAML Rules & Supply-Chain Hardening

- **Automated 7-Gate Pre-Release Readiness Check (`#51`):** Added `cargo xtask release-check [--tag vX.Y.Z]` enforcing MSRV/version parity (`Cargo.toml`, `README.md`, `fuzz/Cargo.toml`), `docs/` navigation parity, `< 20 MiB` release binary budget (`19.20 MiB`), live rule catalog & `testdata/corpus` (`45 TP / 0 FP`) parity, `mdBook`/site assembly + defensive JS hygiene, `fuzz/` Clippy + SemVer progression, and `cargo xtask verify`.
- **OpenSSF Best Practices & Silver Readiness (`#49`, `Refs #21`):** Added 12-month+ roadmap ([`ROADMAP.md`](https://github.com/fike/uirapia/blob/main/ROADMAP.md) & [Project Roadmap](../explanation/roadmap.md)), formal [Security Assurance Case](../security/assurance-case.md), coding/testing/regression policies ([`CONTRIBUTING.md`](https://github.com/fike/uirapia/blob/main/CONTRIBUTING.md)), CVE & researcher credit workflow ([`SECURITY.md`](https://github.com/fike/uirapia/blob/main/SECURITY.md)), `< 7`-day access continuity safeguards ([`GOVERNANCE.md`](https://github.com/fike/uirapia/blob/main/GOVERNANCE.md)), POSIX `PREFIX`/`DESTDIR` + `--uninstall` support in `install.sh`, Cosign/SLSA signature verification docs, and `>= 80%` `cargo-llvm-cov` CI statement coverage gate.
- **Live `FIRST.org` EPSS + `CISA KEV` Enrichment & `pnpm` / `Yarn` Lockfile Parsers ([ADR 0012](../adr/0012-live-epss-kev-sync-and-pnpm-yarn-lockfiles.md), `#19`):** Extended `uirapia advisories sync` over `rustls` with opt-in `FIRST.org` EPSS (`epss` + `epss_percentile`) batch queries and `CISA KEV` catalog tagging (`--epss-url`, `--kev-url`, `--no-enrich`), propagated `epss_percentile` through `Finding`, `SbomVulnerability`, SARIF 2.1.0, and CycloneDX 1.6, and added bounded `pnpm-lock.yaml` (`v5.4`–`v9`) and `yarn.lock` (`Classic v1` & `Berry v2`–`v4`) parsers (`15` lockfile/manifest formats total).
- **Declarative YAML Custom SAST Rule Packs ([ADR 0011](../adr/0011-declarative-yaml-custom-sast-rules.md), `#18`):** Added zero-dependency declarative `.yaml`/`.yml` custom `Tree-sitter` S-expression rule packs (`--rules <PATH>` and workspace-confined `[rules].dirs` in `uirapia.toml`) sharing the single-pass `O(F + R)` CST across all 11 SAST grammars, exposed in `uirapia rules`, SARIF 2.1.0 `driver.rules`, `uirapia mcp` (`rules_dir`), and `uirapia lsp`.
- **OpenSSF Scorecard, CodeQL, Cosign/SLSA & Fuzz Hardening (`#21`):** Added SHA-pinned GitHub Actions across all workflows, [`.github/workflows/codeql.yml`](https://github.com/fike/uirapia/blob/main/.github/workflows/codeql.yml) (`actions`, `javascript-typescript`, `rust`), [`.github/workflows/scorecard.yml`](https://github.com/fike/uirapia/blob/main/.github/workflows/scorecard.yml), `site/.well-known/security.txt` (`RFC 9116`), `.github/dependabot.yml`, keyless Sigstore Cosign (`SHA256SUMS.txt.sigstore.json`) + GitHub SLSA Build Provenance attestations in `release.yml`, isolated `fuzz/` (`cargo-fuzz`) targets, and workspace `rust-version = "1.90"` (`tree-sitter 0.27`).
- **Agentic MCP Triage & Advisory Telemetry ([ADR 0010](../adr/0010-agentic-mcp-triage-and-advisory-telemetry.md)):** Added `uirapia_triage_vex` (workspace-confined, symlink-safe `.uirapia-baseline.json` and `OpenVEX v0.2.0` triage persistence bound to 64-hex AST fingerprints) and `uirapia_advisories_status` (offline SCA cache freshness, `CISA KEV` / `EPSS`, and lockfile telemetry) to `uirapia mcp` (`9` tools total), alongside `uirapia advisories status` CLI parity (`0` new crates in `Cargo.lock`).
- **Zero-Trust Subprocess Plugin Dispatcher ([ADR 0009](../adr/0009-zero-trust-subprocess-plugin-dispatcher.md)):** Added `uirapia plugin list|trust|verify|remove|run` plus confined read/execute-only MCP tools (`uirapia_list_plugins`, `uirapia_run_plugin`) to run heavy external auditors (`uirapia-<name>`, e.g., Cloud CSPM / live cluster probes) from `~/.uirapia/plugins` with mandatory pre-spawn `SHA-256` pinning (`plugins.toml`), symlink rejection, `32 MiB` bounded `stdio`, timeout reaping, `SARIF 2.1.0` / `Finding` ingestion, and cross-engine secret/ANSI scrubbing (`0` new crates in `Cargo.lock`).
- **Streaming OCI / Docker Container Image Inspection ([ADR 0008](../adr/0008-streaming-oci-container-image-inspection.md)):** Added zero-Docker, zero-disk-extraction `uirapia image <ARCHIVE>` (`.tar`, `.tar.gz`, `.tar.zst` via `flate2` + pure-Rust `ruzstd`), `uirapia sbom --image`, `uirapia advisories sync --image`, and `uirapia_image_scan` MCP tool — covering `apk` (`Alpine`/`Wolfi`) and `dpkg` (`Debian`/`Ubuntu`/Distroless) OS packages, multi-stage Python `.dist-info`/Node `node_modules`/15 supported lockfiles with OCI `.wh.` whiteout folding, multi-layer deleted secrets, and `UIRAPIA-IMG-001..003` config posture rules (`49` -> `52` built-in rules; `12.6 MB` Max RSS on a `1.64 GB` `node:24-bookworm` image) (`#13`).
- **Streaming Git History Secret Scanning ([ADR 0007](../adr/0007-streaming-git-history-secret-scanning.md)):** Added zero-new-dependency bounded streaming `.git` history secret scanning (`--git-history`, `--max-commits <N>`, `max_history_commits`, and `uirapia_scan` MCP parameters) using hardened `git log -p -U0` streams (`64 KiB` line / `256 KiB` hunk bounds with 1-line overlap), safe path normalization, and `0`-commit repo support (`#12`).
- **Native CycloneDX 1.6 SBOM & OpenVEX v0.2.0 ([ADR 0006](../adr/0006-native-cyclonedx-sbom-and-openvex.md)):** Added zero-dependency `CycloneDX 1.6` (`uirapia sbom`, `scan --format cyclonedx`) and bidirectional `OpenVEX v0.2.0` (`scan --format openvex`, `sbom --format openvex`, and `--baseline <openvex.json>`) plus `uirapia_sbom` MCP tool and lockfiles-only inventory fast path.
- **Zero-Allocation Kubernetes, Helm & Terraform IaC Auditing ([ADR 0005](../adr/0005-zero-alloc-k8s-helm-terraform-iac.md)):** Added 10 built-in rules (`UIRAPIA-K8S-001..005` for Kubernetes/Helm YAML and `UIRAPIA-TF-001..005` for Terraform/OpenTofu `.tf` / `.tf.json` / `.tofu` / `.tofu.json`) powered by SIMD prefilters and bounded-stack zero-copy state machines — expanding built-in coverage from `39` to `49` rules.
- **Phase 2 Memory & Latency Optimization:** Added lockfile-first SCA watch plans (`ActiveEcosystems`), exhaustive SAST `Aho-Corasick` prefilters, bounded `LargeAstLimiter` concurrency, and bounded secret DFA size (`Linux Kernel` `-84.6%` Max RSS / `-75.0%` wall time).
- **POSIX Shell Installer (`install.sh`):** Added `install.sh` with `SHA256SUMS.txt` checksum verification, version pinning (`--version`), and custom install directory (`--dir`) (`#1`).
- **GitHub Pages Website & `mdBook` Portal:** Launched the static landing page and zero-duplication Diátaxis `mdBook` documentation portal (`cargo xtask build-site`, [ADR 0004](../adr/0004-static-website-mdbook-and-tech-writer.md)) (`#2`, `#3`).
- **Tech Writer Agent Harness:** Added `.agents/subagents/tech-writer.md` and `.agents/skills/tech-writer-docs/SKILL.md` (`#2`).
- **OpenCode v2.0 Guide:** Added OpenCode v2.0 MCP setup, Code Mode permissions, and verification steps in [AI Agents & CI Guide](../how-to/ai-agents-and-ci.md).
- **Security Dependency Update:** Upgraded `serde_json` to `>= 1.0.157` (`RUSTSEC-2026-0649`, `RUSTSEC-2026-0650`, `RUSTSEC-2026-0659`) (`#2`).

### `v0.1.0` (`2026-12-06`) — Initial Public Release

- **Single-Pass Engine (`Rust 2024`, `Apache-2.0`, `#![forbid(unsafe_code)]`):** Reads each file once in parallel (`ignore` + `rayon`) and dispatches SAST, Secrets, Reachable SCA, and IaC/MCP auditors simultaneously.
- **Structural Tree-sitter SAST (`27` rules):** Python, JS/TS/TSX, Go, Rust, Java, PHP, C/C++, and Ruby/Rails.
- **SIMD + Entropy Secrets (`4` rules):** `Aho-Corasick` prefiltering, Shannon entropy validation, and cross-engine snippet scrubbing.
- **Reachable SCA (`12` lockfile/manifest formats):** Offline default scanning plus `uirapia advisories sync` batch `OSV.dev` queries over `rustls` with `EPSS` and `CISA KEV` enrichment (`-72.5%` transitive alert noise reduction).
- **IaC, CI/CD & Agentic Security (`7` rules):** Audits `mcp.json`, `SKILL.md`/`AGENTS.md` prompt injection and BiDi overrides, GitHub Actions, and Dockerfiles.
- **Native Protocols:** OASIS SARIF 2.1.0 export and deduplicating `uirapia merge`, OpenVEX `.uirapia-baseline.json`, confined `uirapia mcp` stdio server, UTF-16 `uirapia lsp` server, and `uirapia init --agents`.

## 4. Pre-Release Readiness Checklist

Run this repeatable four-phase gate before cutting every release tag (`vX.Y.Z`):

1. **Automated Pre-Release Parity Gate:**
   - Pre-release on `main`: run `cargo xtask release-check` to enforce `Cargo.toml` MSRV parity with `README.md` and `fuzz/Cargo.toml`, zero broken or unindexed pages across `docs/README.md`, `docs/SUMMARY.md`, and all `docs/**/*.md` relative links (plus zero raw Mermaid fences and valid `docs/assets`/`site/assets` SVGs), release binary size (`< 20 MiB`), bidirectional live `uirapia rules --format json` catalog parity with `docs/reference/rules.md` and `site/index.html`, self-scan (`uirapia scan . --fail-on high`), `testdata/corpus` (`0` false positives), `cargo xtask build-site` (compiled HTML/edit-URL/Mermaid/internal-link/anchor/SVG validation plus optional headless Chrome/CDP reflow, zero-JS panel, and SVG `<text>` overlap checks via `--browser` / `--require-browser`), `cargo clippy --manifest-path fuzz/Cargo.toml --bins --locked -- -D warnings` + isolated scratch-corpus `cargo +nightly fuzz` smoke runs (`-rss_limit_mb=2048`, when installed), `cargo semver-checks` (when installed) + SemVer monotonic progression, and full `cargo xtask verify`.
   - On the release-cut branch: run `cargo xtask release-check --tag vX.Y.Z` to verify `changelog.d/` has zero uncompiled fragments and `Cargo.toml`, `CHANGELOG.md`, `crates/uirapia-*/README.md` minor-version snippets (plus `findings_to_sarif(..., "X.Y.Z")`), `docs/reference/releases.md`, and `site/{index.html,404.html}` all match `vX.Y.Z`.
2. **Coverage, SemVer Compatibility & Supply-Chain Audit:**
   - Verify `cargo llvm-cov --workspace --exclude xtask --summary-only --fail-under-lines 80` and `cargo llvm-cov -p xtask --summary-only --fail-under-lines 70`.
   - Run `cargo semver-checks check-release --workspace --exclude xtask` to verify public library crate API compatibility against the previous release (`0.Y.0` bump required for breaking changes in `0.x`; `X.0.0` post-`1.0`).
   - Verify `cargo deny check` passes without copyleft or unreviewed advisories and zero open high/critical alerts remain in GitHub Code Scanning or Dependabot.
3. **Fuzzing, End-to-End, Stress & Mega-Repository Qualification:**
   - Verify isolated fuzz targets (`cargo clippy --manifest-path fuzz/Cargo.toml --bins --locked -- -D warnings`, keeping `fuzz/Cargo.lock` synchronized with workspace crate versions), confirm deterministic stable-Rust `fuzz/corpus/` replay (`cargo test -p uirapia --test fuzz_corpus_replay`, also part of `cargo test --workspace`), run bounded `libFuzzer` smoke campaigns (automated weekly via `.github/workflows/fuzz.yml`, or locally via `cargo +nightly fuzz run <target> -- -max_total_time=30` across `fuzz_core_text_and_paths`, `fuzz_sarif_vex_sbom`, `fuzz_lockfiles_and_tar`, `fuzz_iac_and_oci`, `fuzz_lsp_and_mcp`, and `fuzz_sast_tree_sitter`), and run `PROPTEST_CASES=2000 cargo test --workspace` with zero panics, OOMs, or timeouts.
   - Smoke-test CLI commands (`scan`, `image`, `sbom`, `advisories sync|status`, `plugin`, `rules`, `merge`, `init --agents`), `uirapia mcp` (all 9 tools), and `uirapia lsp`.
   - Validate paired `testdata/corpus` precision (`100%`, `0` false positives on `safe.*`) and Mega-Repository scale checks (`PostgreSQL`, `Kubernetes`, `Linux Kernel`, holding `Max RSS < 350 MiB` and binary `< 20 MiB`).
4. **Version Cut & Signed Tag Publication:**
   - Bump `[workspace.package].version` in `Cargo.toml` (refreshing both `Cargo.lock` and `fuzz/Cargo.lock`), update `crates/uirapia-*/README.md` dependency snippets to the `X.Y` minor series (and `crates/uirapia-sarif/README.md` `findings_to_sarif` example to `"X.Y.Z"`), run `cargo xtask changelog --version X.Y.Z` to compile `changelog.d/` fragments and promote `## [Unreleased]` into `## [X.Y.Z] - YYYY-MM-DD` in `CHANGELOG.md`, update `docs/reference/releases.md` tables and `site/{index.html,404.html}` (`.logo-version` + `#releases`), pass `cargo xtask release-check --tag vX.Y.Z` (strict SemVer 2.0.0 tag & pre-release precedence validation, honoring `CARGO_TARGET_DIR`), merge via PR (`Closes #<id>`, verified by CI `msrv` `1.90.0` + `verify` jobs), push annotated signed tag `vX.Y.Z` (triggering `release.yml` Linux/Windows builds with `!cancelled()`, `LC_ALL=C` checksums, and Cosign signing before race-safe upload, plus `docs.yml` GitHub Pages deployment), and run Sumex `cross-build-macos` + `publish-macos-release` (`UIRAPIA_RELEASE_TAG=vX.Y.Z cargo xtask release-macos --upload`, or `release.yml` `workflow_dispatch` `include_macos=true` fallback), with `publish-crates.yml` dispatched manually via `workflow_dispatch` with required `tag=vX.Y.Z`.

### Release Binary Footprint Budget (`< 20 MiB`)

Every PR, release build, and `xtask` check enforces Uirapia's compact core binary budget ([ADR 0003](../adr/0003-modular-plugins-and-roadmap.md)) using portable byte checks (`wc -c` + `awk` in workflows, `check_release_binary_budget` in `xtask`):

| Gate / Setting | Threshold or Value | Where Enforced |
| :--- | :--- | :--- |
| **Early warning** | `>= 18.50 MiB` (`19,398,656 B`) | `ci.yml`, `release.yml`, `cargo xtask release-check`, `cargo xtask release-macos` |
| **Hard cap** | `< 20.00 MiB` (`20,971,520 B`) | Fails `ci.yml`, `release.yml`, `cargo xtask release-check`, `cargo xtask release-macos` |
| **Global release profile** | `opt-level = "z"`, `lto = "fat"`, `panic = "abort"`, `strip = "symbols"`, `codegen-units = 1` | `Cargo.toml` (`[profile.release]`) |
| **Hot-path overrides (`opt-level = 3`)** | `uirapia-sast`, `uirapia-secrets`, `aho-corasick`, `memchr`, `tree-sitter`, `rayon` | `Cargo.toml` (`[profile.release.package.*]`) |

Keeping hot-loop scanning crates at `opt-level = 3` preserves scan throughput and startup latency while `uirapia-core`, `uirapia-iac`, `uirapia-sca`, networking, CLI/server, and configuration crates inherit `opt-level = "z"` for minimal binary size. Unused default features on `sha2` (`oid`) and `toml` (`display` scoped strictly to `uirapia-cli`) are disabled, and `deny.toml` enforces `multiple-versions = "deny"`. Benchmarking `RUSTFLAGS="-C force-unwind-tables=no"` saved `0 B` (`18,583,016 B` identical; remaining `.eh_frame` comes from precompiled `std` and C grammar/crypto objects), so no global `RUSTFLAGS` override is used.
