# CLI & Protocol Reference

<!-- SPDX-License-Identifier: Apache-2.0 -->

## Commands

| Command | Purpose |
| :--- | :--- |
| `uirapia scan [PATH]` | Run single-pass offline SAST (`Tree-sitter`), Secrets (SIMD + entropy + `--git-history`), Reachable SCA, and `IaC`/`MCP` checks (`--format text\|json\|sarif\|cyclonedx\|cdx\|openvex\|vex`). |
| `uirapia image <ARCHIVE>` | Stream an OCI / `docker save` container archive (`.tar`, `.tar.gz`, `.tar.zst`) without Docker (`apk`, `dpkg`, lockfiles, multi-layer secrets, `UIRAPIA-IMG-001..003`). |
| `uirapia sbom [PATH\|--image TAR]` | Emit native `CycloneDX 1.6` SBOM/AIBOM with `OmniBOR` (`gitoid:blob:sha256`) hashes (fast lockfile + AI manifest path; `--no-aibom` opt-out; opt-in `--include-plugins` / `--plugin-dir`) or `OpenVEX v0.2.0` JSON-LD (`--format\|-f cyclonedx\|cdx\|openvex\|vex`, `--with-vex`, `--advisory-db <FILE>`, `--baseline <FILE>`, `--vex <FILE_OR_DIR>`, `--ignore-vendor-vex`, `--output\|-o <FILE>`). |
| `uirapia advisories sync [PATH\|--image TAR]` | Query `OSV.dev`, `FIRST.org` `EPSS` (`epss` + `epss_percentile`), `CISA KEV`, and `CISA Vulnrichment` SSVC (`exploitation`, `automatable`, `technical_impact`) for lockfiles or OCI archives (`--dry-run`, `--format\|-f text\|json`, `--api-url`, `--epss-url`, `--kev-url`, `--vulnrichment-url`, `--no-enrich`, `--output\|-o <FILE\|->`) into `.uirapia-advisories.json` ([ADR 0014](../adr/0014-compact-cisa-vulnrichment-ssvc-index.md), [ADR 0019](../adr/0019-cross-ecosystem-osv-sync-privacy-policy.md)). |
| `uirapia advisories status [PATH] [--advisory-db <FILE>] [--format\|-f text\|json]` | Inspect offline built-in + cached advisory telemetry (`KEV`/`EPSS`/Vulnrichment `SSVC` counts and `vulnrichment_status`, lockfiles, cache age, unified `168h` / `[advisories].max_age_hours` `sync_recommended` threshold, fail-closed future-`mtime` > `300s`) without network calls; exits `2` with empty `stdout` on missing explicit `--advisory-db` or corrupt/symlinked cache. |
| `uirapia plugin <list\|trust\|verify\|remove\|run>` | Manage and execute `SHA-256`-verified external subprocess plugins (`uirapia-<name>`) isolated from scanned repositories ([ADR 0009](../adr/0009-zero-trust-subprocess-plugin-dispatcher.md)). |
| `uirapia rules [explain <RULE_ID> \| OPTIONS]` | List all [66 built-in rules](./rules.md) plus workspace/`--rules` declarative YAML custom rules (`--engine`, `--severity`, `--language`, `--format\|-f text\|json`), or explain a single detection rule or attack-chain pattern (`UIRAPIA-CHAIN-001..005`) in full detail. |
| `uirapia merge [-o\|--output <FILE\|->] [--] <SARIF...>` | Preserve distinct per-driver `runs[]` (OASIS SARIF 2.1.0 §3.14), `codeFlows`, `relatedLocations`, `suppressions`, `invocations`, and unknown fields while normalizing cross-OS/percent-encoded URIs, supporting optional SARIF fields (`ruleIndex`, omitted `level`, `markdown` messages, logical locations), deduplicating fingerprinted findings, and keeping distinct unfingerprinted findings by message. |
| `uirapia mcp` | Start the JSON-RPC 2.0 Model Context Protocol (`2024-11-05`) server over `stdio` ([9 tools](#mcp-protocol-tools-uirapia-mcp); see [MCP Setup Guide](../how-to/ai-agents-and-ci.md#2-configure-the-model-context-protocol-mcp-server)). |
| `uirapia lsp` | Start the JSON-RPC 2.0 Language Server Protocol (`Content-Length` stdio) server ([LSP Methods](#lsp-protocol-methods-uirapia-lsp)). |
| `uirapia init [PATH] [--agents] [--force]` | Generate starter `uirapia.toml` and (with `--agents`) install the 6 Apache-2.0 AppSec skills (`.agents/skills/`) and read-only reviewer subagent (`.agents/subagents/uirapia-appsec-reviewer.md`). Existing regular files are preserved with a `stderr` notice unless `--force` is passed. |
| `uirapia completions <SHELL>` | Emit zero-dependency shell completions to `stdout` for `bash`, `zsh`, `fish`, `powershell`, or `elvish` ([Shell Completions](#shell-completions-uirapia-completions)). |
| `uirapia diff <OLD.sarif> <NEW.sarif>` | Compare two `SARIF 2.1.0` snapshots offline (`uirapia/v2` + `v1` fallback fingerprints) and gate on newly introduced findings ([SARIF Snapshot Diff](#sarif-snapshot-diff-uirapia-diff)). |
| `uirapia doctor [PATH] [OPTIONS]` | Run offline diagnostics for `uirapia.toml`, `git`, advisory cache health, `SHA-256` plugins, and environment variables ([Environment Diagnostics](#environment-diagnostics-uirapia-doctor)). |
| `uirapia baseline audit [PATH] [OPTIONS]` | Detect orphaned entries in `.uirapia-baseline.json` or `OpenVEX v0.2.0` against live scan findings, with opt-in atomic `--prune` ([Baseline Audit](#baseline-audit-uirapia-baseline-audit)). |
| `uirapia version` (`-V`, `--version`) | Print `uirapia` version and exit `0`. |
| `uirapia help` (`-h`, `--help`) | Print CLI usage help and exit `0`. |

## Exit Codes

- `0`: Clean scan (or all findings below `--fail-on` threshold) / successful command.
- `1`: One or more active security findings met or exceeded `--fail-on` (defaults to `uirapia.toml` `[scan].fail_on` or `high`), or `uirapia plugin verify` detected a digest mismatch.
- `2`: Usage, CLI flag, conflicting option, invalid URL/archive/target (including corrupt `.tar.gz`/`.tar.zst`/`.tar` streams and decompression-bomb rejections), configuration/input validation error (`uirapia.toml`, `--baseline`, `--diff`, missing explicit `--advisory-db`, corrupt advisory cache, invalid YAML rule, `init` on a non-directory target, unknown `help <parent> <topic>`, or `uirapia plugin run` SHA-256 verification failure).
- `3`: Unexpected internal engine, network/HTTP redirect, or I/O error.

## Scan Flags (`uirapia scan`)

All options accept both `--flag value` and `--flag=value` (plus `-f=value` and `-o=value`), and `--format` values are case-insensitive. Help detection skips values consumed by value-taking flags (for example, `--description -h` does not trigger `--help`). Unknown flags and invalid enum values include typo suggestions (`did you mean ...?`) and valid choices.

- `--format <text|json|sarif|cyclonedx|cdx|openvex|vex>` (or `-f`): Select output format (default `text`, case-insensitive). `--format json` emits a bare JSON array (`Finding[]`), distinct from MCP's wrapped response object.
- `--fail-on <info|low|medium|high|critical>`: Minimum finding severity triggering exit code `1` (defaults to `uirapia.toml` `[scan].fail_on` or `high`).
- `--fail-on-ssvc <act|attend|track-star>`: Gate exit code `1` on deterministic `CISA SSVC v2.1` decision urgency ([ADR 0015](../adr/0015-deterministic-ssvc-v2-1-and-cisa-bod-26-04-engine.md); also accepts `track*`, rejects `track` with exit `2`). When passed without explicit `--fail-on`, gates solely on SSVC urgency; when combined with explicit `--fail-on`, fails if either threshold matches.
- `--diff <GIT_REF>`: Restrict working-tree SAST, Secrets, and IaC scanning to tracked files changed relative to `<GIT_REF>` plus untracked non-ignored files (`git ls-files --others --exclude-standard`); when changed lockfiles introduce active SCA watches, untouched workspace source files are observed strictly for import reachability (without emitting non-diff SAST/Secrets/IaC findings), and when paired with `--git-history`, limits history traversal to `<GIT_REF>..HEAD`.
- `--git-history[=<never|auto|always>]` (or `--git-history <MODE>`): Stream `git log -p -U0` in bounded `64 KiB` / `256 KiB` buffers to detect secrets committed in past revisions (including deleted files). Bare `--git-history` defaults to `always` (exits `2` if `.git` is missing); `--git-history=auto` (or `--git-history auto`) sweeps commit history when `.git` exists and emits a `stderr` note while completing the filesystem scan cleanly in `.git`-less CAS sandboxes or release tarballs.
- `--max-commits <N>`: Maximum commits inspected by `--git-history` (default `500`; `0` inspects full commit history).
- `--max-line-bytes <BYTES>`: Opt-in guard that skips any scanned file containing a single line strictly longer than `<BYTES>` (excluding trailing `\r`/`\n`). Overrides `[scan].max_line_bytes` in `uirapia.toml`. Disabled by default so untrusted code cannot bypass detection by padding or minifying onto one line; rejects `0` with exit code `2` and always prints skipped counts and sanitized preview paths to `stderr` (never `stdout`). Example: `uirapia scan . --max-line-bytes 65536` (prefer `[scan].exclude` for known build/vendor output directories).
- `--slow-files-ms <MS>`: Diagnostic mode that reports per-file scan durations `>= <MS>` ms (slowest first, up to 50 entries, sanitized paths) strictly to `stderr` with zero impact on `stdout` structured outputs (`json`, `sarif`, `cyclonedx`, `openvex`). Example: `uirapia scan . --slow-files-ms 100`. Pass `0` to report every scanned file; skipped when omitted (zero `Instant::now()` overhead).
- `--baseline <FILE>`: Suppress findings via `.uirapia-baseline.json` (auto-discovered at repo root) or an `OpenVEX v0.2.0` JSON-LD document. Validated and loaded **before** scanning or running plugins (exits `2` immediately on missing/corrupt files). Statuses `not_affected` and `fixed` suppress matching 64-hex fingerprints (matching canonical `uirapia/v2` structural/secret fingerprints for `SAST`/`Secrets`/`IaC` with automatic `uirapia/v1` legacy fallback for `v0.2.x` baselines, and exact `(type, namespace, name, version)` `purl` matches in `OpenVEX`); `under_investigation` and `affected` remain active and blocking with `vex_status` annotations.
- `--vex <FILE_OR_DIR>`: Repeatable multi-source VEX ingestion auto-detecting `OASIS CSAF 2.0` (`csaf_vex`), `OpenVEX v0.2.0`, and `CycloneDX 1.6 VEX` JSON files (supports directories up to depth `8`, `256` files, rejecting symlinks and empty directories; [ADR 0016](../adr/0016-multi-source-oasis-csaf-2-0-vex-ingestion-and-precedence.md)). SARIF 2.1.0 output records suppressed findings under `suppressions[]` with `properties.vex_provenance` (`local_openvex`, `vendor_csaf`, `external_openvex`, `ast_unreachable`).
- `--ignore-vendor-vex`: Strict policy mode that still validates `--vex` inputs fail-closed (`exit 2` on corrupt/hostile files) while ignoring upstream vendor/external suppressions (`vendor_csaf`, `external_openvex`); local `--baseline` (`local_openvex`) and `ast_unreachable` annotations remain active.
- `--ignore-inline-suppressions`: Strict CI policy mode that ignores in-source `uirapia:ignore <RULE_ID> -- <reason>` comments so suppressed findings remain active and blocking.
- `--no-chains`: Disable deterministic multi-domain attack-chain correlation (`UIRAPIA-CHAIN-001..005`; [ADR 0018](../adr/0018-deterministic-multi-domain-attack-chain-correlation.md)). When enabled (default), correlated chains annotate participating results via text badges/summary, per-finding JSON `attack_chains[]` (within the bare `Finding[]` array), SARIF 2.1.0 `relatedLocations[]` + `properties.attack_chains`, and MCP top-level `attack_chains` without mutating individual severities or fingerprints.
- `--advisory-db <FILE>`: Load a custom offline OSV advisory JSON database.
- `--require-fresh-advisories`: Fail closed with exit code `2` whenever workspace lockfiles exist without a valid, fresh advisory cache (emits a concise single-line `stderr` notice referencing the scanned target path — `uirapia advisories sync <target>` — by default even without this gate; no-op when `0` lockfiles exist).
- `--max-advisory-age-hours <HOURS>`: Maximum age in hours before `.uirapia-advisories.json` (or `--advisory-db <FILE>`) is treated as stale by `uirapia scan` (default `168` hours / 7 days; unified with `uirapia advisories status` and `[advisories].max_age_hours`).
- `--rules <PATH>`: Load declarative YAML `Tree-sitter` custom SAST rule manifests from a `.yaml`/`.yml` file or directory (repeatable; runs on the shared single-pass CST alongside `[rules].dirs`; allows paths outside workspace root while rejecting symlinks).
- `-o, --output <FILE|->`: Write rendered output atomically (creating missing parent directories without following symlinks) to `<FILE>`, or pass `-` to write to `stdout`.
- `--color <auto|always|never>`: Control ANSI color badges in `text` output (default `auto`; disables ANSI when writing to a file, non-TTY, non-empty `NO_COLOR`, or case-insensitive `TERM=dumb`).
- `--`: Explicit POSIX end-of-options separator (`scan`, `image`, `sbom`, `advisories sync|status`, `merge`, `init`, `rules`, `mcp`, `lsp`, `plugin list|trust|verify|remove|run`) so paths or subcommand arguments starting with `-` are never misinterpreted as flags.

## Container Image Flags (`uirapia image <ARCHIVE>`)

- `<ARCHIVE>`: Path to `.tar`, `.tar.gz`, or `.tar.zst` OCI / `docker save` archive (streamed zero-disk in memory).
- Supports `--format|-f <text|json|sarif|cyclonedx|cdx|openvex|vex>`, `--fail-on <SEVERITY>` (defaults to `uirapia.toml` `[scan].fail_on` or `high`), `--fail-on-ssvc <act|attend|track-star>`, `--baseline <FILE>` (validated before streaming layers), repeatable `--vex <FILE_OR_DIR>`, `--ignore-vendor-vex`, `--advisory-db <FILE>`, `--no-chains`, `--no-aibom`, `--output|-o <FILE|->` (with atomic writes and parent-directory creation), and `--color <auto|always|never>`. Prints sanitized `RepoTags` and `, N attack chain(s)` summaries on `stderr`.

## SBOM & OpenVEX Flags (`uirapia sbom`)

- `[PATH]` or `--image <ARCHIVE>`: Scan workspace lockfiles (default `.`) or a local OCI / `docker save` archive. Combining positional `[PATH]` with `--image` is rejected with exit `2`.
- `--format|-f <cyclonedx|cdx|openvex|vex>`: Output `CycloneDX 1.6` (default) or `OpenVEX v0.2.0` JSON-LD (case-insensitive).
- `--with-vex`: Run reachability analysis and embed VEX vulnerability triage statements inside `CycloneDX 1.6` output (always active for `--format openvex`).
- `--no-aibom`: Omit redacted AI/ML models, `MCP` `services[]`, agent skills/instructions, and AI/ML SDK category tags while preserving software lockfile components and lockfile `OmniBOR` `externalReferences`.
- `--include-plugins`: Include `SHA-256`-verified external plugins from the trusted registry under `metadata.tools.components[]` with `SHA-256` and `gitoid:blob:sha256` hashes (fails closed with exit `2` on tampered binaries).
- `--plugin-dir <DIR>`: Override the trusted plugin directory (implies `--include-plugins`; fails closed with exit `2` when missing or untrusted).
- `--advisory-db <FILE>`: Load a custom offline advisory JSON cache for VEX evaluation (rejected with exit `2` unless `--with-vex` or `--format openvex` is set).
- `--baseline <FILE>`: Apply baseline / OpenVEX suppressions to both `--format openvex` and `--format cyclonedx --with-vex` (rejected with exit `2` unless `--with-vex` or `--format openvex` is set; omits suppressed vulnerabilities cleanly while keeping full BOM components intact).
- `--vex <FILE_OR_DIR>`: Repeatable multi-source VEX overlay (`OASIS CSAF 2.0`, `OpenVEX v0.2.0`, or `CycloneDX 1.6 VEX`, matching `uirapia scan` precedence; rejected with exit `2` unless `--with-vex` or `--format openvex` is set).
- `--ignore-vendor-vex`: Validate `--vex` inputs fail-closed (`exit 2` on corrupt/hostile files) while ignoring vendor/external suppressions and preserving local `--baseline` triage (rejected with exit `2` unless `--with-vex` or `--format openvex` is set).
- `--output|-o <FILE|->`: Write output atomically (creating missing parent directories) to `<FILE>`, or `-` for `stdout`.

## Advisory Sync & Status Flags (`uirapia advisories`)

- `uirapia advisories sync [PATH|--image <ARCHIVE>]`:
  - Combining positional `[PATH]` with `--image` is rejected with exit `2`; invalid/SSRF-refused URLs exit `2`, while network failures and HTTP redirects exit `3`.
  - `--api-url <URL>`: Override the `OSV.dev` batch query endpoint. When `--api-url` uses loopback HTTP (`localhost`, `127.0.0.1`, `[::1]`), default public `EPSS`/`KEV`/`Vulnrichment` enrichment feeds are skipped to keep local mirrors/tests hermetic; pass `--epss-url`, `--kev-url`, and/or `--vulnrichment-url` explicitly to enable them. Unqueried `epss` and `kev` fields are omitted from cached advisory JSON (never written as `0.0`/`false`), and `stderr` reports each skipped source explicitly.
  - `--epss-url <URL>`: Override the `FIRST.org` EPSS lookup endpoint (`epss` + `epss_percentile`).
  - `--kev-url <URL>`: Override the `CISA KEV` Known Exploited Vulnerabilities JSON catalog endpoint.
  - `--vulnrichment-url <URL>`: Override the `CISA Vulnrichment` source ([ADR 0014](../adr/0014-compact-cisa-vulnrichment-ssvc-index.md)). Base URLs (default `https://raw.githubusercontent.com/cisagov/vulnrichment/develop`) perform bounded targeted CVE 5.1 ADP lookups (`<= 500` CVEs, `KEV`-first/`EPSS`-descending, `2 MiB` per CVE / `32 MiB` total); URLs ending in `.json` or `.json.gz` switch to streaming compact index mode (`16 MiB` limit, skipping unmatched CVEs with zero DOM retention).
  - `--exclude-package <ECO:PATTERN>`: Exclude matching packages from outbound `OSV.dev` queries (repeatable; unioned with `[advisories].exclude_packages`, overriding `VerifiedPublic` provenance).
  - `--only-verified-public`: Query only packages with positive public-registry provenance (withholding `UnknownOrigin` dependencies such as `go.mod`, `pom.xml`, or lockfiles lacking registry URLs).
  - `--respect-goprivate`: Opt into excluding Go module prefixes from the `GOPRIVATE` environment variable (ignored by default for deterministic config-only behavior).
  - `--dry-run`: Compute and print the exact deterministic outbound `OSV.dev` query plan strictly offline with zero network requests and without creating or modifying `.uirapia-advisories.json` or any `--output` destination. Still validates sync URLs and `uirapia.toml` fail-closed (`exit 2`), shows only would-query `(ecosystem, name, version, provenance)` tuples, and reports aggregate skip-reason counts (`non_public_origin`, `unlisted_os_distro`, `unknown_origin_only_verified_public`, `excluded_by_policy`) without printing private package names or custom OS distro IDs.
  - `--format|-f <text|json>`: Output format for `--dry-run` (default `text`, case-insensitive; rejected with exit `2` unless `--dry-run` is set).
  - `--no-enrich`: Skip `FIRST.org` EPSS, `CISA KEV`, and `CISA Vulnrichment` SSVC enrichment queries (fetch `OSV.dev` advisories only).
  - `--output|-o <FILE|->`: Destination cache path (default `.uirapia-advisories.json`; pass `-` to stream JSON to `stdout`). Ignored without writing when `--dry-run` is set.
  - **Supported `OSV.dev` ecosystems & outbound privacy boundary (`ADR 0019`, `#509`):** Queries `OSV.dev` with ecosystem, package name, and version only (never source code, paths, or snippets) for `cargo`, `npm`, `pypi`, `go`, `maven`, `packagist`, and `rubygems` workspace lockfiles plus allowlisted container OS ecosystems (`Alpine`, `Alpine:v*`, `Wolfi`, `Chainguard`, `Debian`, `Debian:*`, `Ubuntu`, `Ubuntu:*` via `--image`; unknown/custom `/etc/os-release` `ID=` values are withheld as non-public while retained in local SBOMs). A 3-state provenance lattice (`VerifiedPublic`, `UnknownOrigin`, `NonPublicLocalOrPrivate`) ensures explicit `exclude_packages` overrides `VerifiedPublic`, `VerifiedPublic` overrides `NonPublicLocalOrPrivate`, and `NonPublicLocalOrPrivate` overrides `UnknownOrigin`. All 14 `OSV`-queried lockfile formats plus OCI container metadata (`node_modules/*/package.json`, `node_modules/.package-lock.json`, and PEP 610 `*.dist-info/direct_url.json`) classify non-public origins automatically while retaining skipped packages in local CycloneDX SBOMs and offline scans. `uirapia advisories sync --image` loads `uirapia.toml` fail-closed (rejecting symlinked or malformed configs with exit `2`). Skipped counts print on `stderr` without naming private packages (plus an actionable `[advisories].public_registries` hint when every package is skipped as non-public). Workspace C/C++ lockfiles (`conanfile.txt`, `vcpkg.json`) use built-in or custom `--advisory-db` advisories.
- `uirapia advisories status [PATH]`:
  - `--advisory-db <FILE>`: Inspect a specific offline advisory cache JSON instead of `.uirapia-advisories.json` (exits `2` with empty `stdout` if the explicit file is missing).
  - `--format|-f <text|json>`: Output human-readable summary (showing `missing`/`fresh`/`stale`, cache age/limit, deduplicated `Vulnrichment SSVC` counts, and an actionable `uirapia advisories sync <target>` hint whenever `sync_recommended` is `true`) or structured telemetry JSON (100% offline; case-insensitive; exits `2` with empty `stdout` on corrupt cache JSON).

## Zero-Trust Plugin Commands (`uirapia plugin`)

Plugins live in `~/.uirapia/plugins/` by default (`0o700` directory and binaries, `0o600` `plugins.toml` on Unix; symlinked or group/world-writable `0o022` targets are refused), overridable via `--plugin-dir <DIR>` or the `UIRAPIA_PLUGIN_DIR` environment variable (must be an absolute path without `..`; empty or relative paths are rejected with exit `2`).

- `uirapia plugin list [--plugin-dir <DIR>] [--format|-f text|json]`: Lists registered plugins and verifies pinned `SHA-256` digests against `plugins.toml` (100% offline). When no plugins are registered in `text` mode, `stdout` stays empty and the notice prints to `stderr` (`json` emits `[]`).
- `uirapia plugin trust <BINARY> [--name <NAME>] [--version <VER>] [--description <DESC>] [--plugin-dir <DIR>]`: Atomically installs a plugin binary (`0o700` on Unix) into the trusted user plugin directory (handling self-retrust without truncation) and pins its `SHA-256` digest in `plugins.toml` (`0o600`).
- `uirapia plugin verify [<NAME>] [--plugin-dir <DIR>]`: Writes `ok` / `FAIL` results to `stdout` (empty registry prints notice to `stderr`) and exits `0` if every pinned binary matches its `SHA-256` digest without symlink escapes, or `1` otherwise (100% offline).
- `uirapia plugin remove <NAME> [--plugin-dir <DIR>]`: Removes a trusted plugin entry and unlinks its regular file or symlink executable (including dangling symlinks) without following symlinks.
- `uirapia plugin run <NAME> [--plugin-dir <DIR>] [--format|-f text|json|sarif] [--fail-on <SEV>] [--baseline <FILE>] [--timeout-secs <N>] [-o|--output <FILE|->] [--color <auto|always|never>] [-- <ARGS...>]`:
  - **Pre-spawn checks:** Validates `uirapia.toml` `[scan].fail_on` and `--baseline` before execution and verifies `SHA-256` against `plugins.toml` (exiting `2` on mismatch).
  - **Bounded execution & timeouts:** Runs `uirapia-<NAME>` via `stdio` (`--timeout-secs >= 1`, default `120`; `0` exits `2`) while draining `stderr` safely under the shared deadline.
  - **Output ingestion & scrubbing:** Parses `SARIF 2.1.0` / `Finding` JSON (rejecting `--format cyclonedx|openvex` with exit `2`) and scrubs ANSI/BiDi/secret strings across all finding fields (`rule_id`, `path`, `owasp`, `message`, `remediation`, `snippet`, `fingerprint`, `legacy_fingerprint`, `purl`, `vex_status`) and `stderr`.

## Shell Completions (`uirapia completions`)

Generate static completion scripts straight from the CLI's canonical `TOP_LEVEL_COMMANDS` and `*_KNOWN_FLAGS` tables with zero extra dependencies (`stdout` only; exits `2` with typo suggestions on unknown shells):

```bash
source <(uirapia completions bash)           # Bash
uirapia completions zsh > _uirapia           # Zsh (place in fpath)
uirapia completions fish | source            # Fish
uirapia completions powershell | Invoke-Expression  # PowerShell
eval (uirapia completions elvish | slurp)    # Elvish
```

## SARIF Snapshot Diff (`uirapia diff`)

Compare two `SARIF 2.1.0` reports offline without Git history (each capped at `MAX_SARIF_INPUT_BYTES = 64 MiB` via `read_bounded_regular_file`, refusing symlinks and failing closed with exit `2` and empty `stdout` on malformed inputs):

```bash
uirapia diff base.sarif head.sarif --format text --fail-on high
uirapia diff base.sarif head.sarif --format json --include-resolved -o delta.json
uirapia diff base.sarif head.sarif --format sarif -o new-only.sarif
```

- Matches active (unsuppressed) results across all non-empty `partialFingerprints` values (`uirapia/v2`, `uirapia/v1` fallback, and third-party fingerprints), falling back to `(rule_id, location, normalized message)` for unfingerprinted results.
- Supports `--format|-f <text|json|sarif>`, `--fail-on <info|low|medium|high|critical>` (default `high`), `--include-resolved`, `-o|--output <FILE|->`, `--color <auto|always|never>`, and `--`.
- Emits `uirapia diff: <N> new, <R> resolved, <U> unchanged (<B> >= <SEV>)` to `stderr`, returning exit `1` when any newly introduced finding meets or exceeds `--fail-on`.

## Environment Diagnostics (`uirapia doctor`)

Run a single zero-network diagnostic pass over a workspace or CI runner before scanning:

```bash
uirapia doctor .
uirapia doctor . --format json --strict -o doctor.json
```

- Checks `uirapia.toml` schema validity, `git` binary/version and `.git` presence, advisory cache freshness/corruption/future-`mtime` (honoring `--advisory-db`), trusted plugin directory permissions and `SHA-256` digests (honoring `--plugin-dir` / `UIRAPIA_PLUGIN_DIR`), and recognized environment settings (`NO_COLOR`, `TERM`, `RAYON_NUM_THREADS`, `UIRAPIA_PLUGIN_PASS_ENV`).
- Supports `--format|-f <text|json>`, `--strict`, `--advisory-db <FILE>`, `--plugin-dir <DIR>`, `-o|--output <FILE|->`, `--color <auto|always|never>`, and `--`.
- Exits `0` when healthy (or warnings without `--strict`), `1` on errors (or warnings with `--strict`), and `2` on invalid CLI invocation or non-directory target with empty `stdout`.

## Baseline Audit (`uirapia baseline audit`)

Detect stale or orphaned entries in `.uirapia-baseline.json` or `OpenVEX v0.2.0` documents against live scan findings:

```bash
uirapia baseline audit .
uirapia baseline audit . --baseline triage.openvex.json --format json
uirapia baseline audit . --prune
```

- Read-only by default: exits `1` when one or more entries/statements no longer match any active or suppressed finding (using `uirapia/v2` + `v1` fallback fingerprints and `PURL` matching).
- Pass `--prune` to atomically rewrite the baseline or `OpenVEX` file via `safe_write_file_atomic_no_symlink` (removing orphaned entries/statements, incrementing `OpenVEX` numeric `version`, and updating `timestamp`); fails closed (`exit 2`, empty `stdout`) on missing, corrupt, or symlinked baseline files.
- Supports `--baseline <FILE>`, `--advisory-db <FILE>`, repeatable `--rules <PATH>`, `--format|-f <text|json>`, `--prune`, `-o|--output <FILE|->`, `--color <auto|always|never>`, and `--`.

## Configuration (`uirapia.toml`)

```toml
[scan]
fail_on = "high"
max_file_bytes = 4194304
# max_line_bytes = 65536 # opt-in minified-file guard (disabled by default; warns on stderr)
max_history_commits = 500
git_history = "auto" # "never" | "auto" | "always" (or boolean)
exclude = ["testdata/corpus"]

[advisories]
require_fresh = false
max_age_hours = 168
exclude_packages = ["cargo:acme-*", "npm:@acme/*", "go:github.com/acme/*"]
public_registries = ["https://artifactory.corp.example/api/npm/npm-virtual"]
only_verified_public = false
respect_goprivate = false

[rules]
dirs = ["rules/custom"]
# allow_disable_critical_secrets = false
# disable = ["UIRAPIA-DOCKER-002"]
# severity_override = { UIRAPIA-PY-001 = "medium" }
# [[rules.overrides]]
# paths = ["tests/**/*.py"]
# disable = ["UIRAPIA-PY-001"]
# severity_override = { UIRAPIA-JS-001 = "low" }

[context]
internet_exposed = false # true uplifts mission impact by 1 tier on reachable/unknown findings
mission_impact = "medium" # "low" | "medium" | "high"

[chains]
enabled = true # false disables deterministic multi-domain attack-chain correlation
max_chains = 64 # integer in 1..=256 (default 64)
```

- `uirapia init` generates a minimal starter `uirapia.toml` containing `fail_on`, `max_file_bytes`, and commented starter sections for `# max_line_bytes = 65536`, `# git_history = "auto"`, `# [advisories]`, `# [rules]`, `# [context]`, and `# [chains]`.
- **Fail-closed schema & validation:** `uirapia.toml` enforces `#[serde(deny_unknown_fields)]` across the top-level document and `[scan]`, `[rules]`, `[advisories]`, `[context]`, and `[chains]` sections, rejects symlinks/non-regular files and configs exceeding `1 MiB`, and requires `scan.max_file_bytes > 0`, `scan.max_line_bytes > 0`, and `chains.max_chains` in `1..=256` whenever specified (`exit 2` on unknown keys, invalid enums, out-of-range values, or malformed TOML).
- **`[advisories]` outbound privacy policy (`ADR 0019`):** `exclude_packages` enforces `<ecosystem>:<glob>` (closed prefix allowlist: `*`, `cargo`/`crates.io`, `npm`, `pypi`, `go`, `maven`, `packagist`, `rubygems`, `apk`/`alpine`, `deb`/`debian`/`ubuntu`; up to `1_024` entries, `256` bytes, and `8` `*`/`?` wildcards per pattern) with ecosystem-aware normalization (`PEP 503` for `pypi`, `_` → `-` for `cargo`, case-insensitive host + case-sensitive path for `go`, full `groupId:artifactId` for `maven`, and both `Package:`/`Source:` for `apk`/`deb`). `public_registries` accepts up to `64` strict `https://` prefixes (no userinfo `@`, query, fragment, backslash, or traversal segments) matched on `/` path-segment boundaries. `only_verified_public` withholds `UnknownOrigin` dependencies, and `respect_goprivate` opts into `GOPRIVATE` prefix globs.
- **Opt-in minified-file guard (`[scan].max_line_bytes`):** Disabled by default (`None`) so hostile inputs cannot evade detection by placing payloads on a single `> 64 KiB` line. Prefer `[scan].exclude` for known build/vendor directories. When `[scan].max_line_bytes` (or `--max-line-bytes <BYTES>`) is enabled, skipped files are never silently dropped: CLI emits `uirapia warning: skipped ...` plus `, N skipped (max_line_bytes)` on `stderr` (with up to 5 sanitized preview paths), and `uirapia lsp` clears diagnostics and logs a sanitized `uirapia lsp: skipped ...` warning.
- `[scan].exclude` entries normalize Windows `\` separators and `./` segments and rebase automatically when scanning a subdirectory (for example, `exclude = ["apps/api/gen"]` still excludes `apps/api/gen` when running `uirapia scan apps`), while explicitly targeting an excluded directory or single file bypasses that exclusion so targeted checks still work.
- `[rules].dirs` accepts both directories and individual `.yaml`/`.yml` file paths strictly confined inside the workspace root with no symlink traversal.
- **`[rules]` policy overrides (`disable`, `severity_override`, `[[rules.overrides]]`):** Validated fail-closed (`exit 2`) before scanning: unknown keys, `..` path traversal, empty override blocks, unknown rule IDs (with `did you mean` hints), and disabling `Critical` secret rules without `allow_disable_critical_secrets = true` are rejected. Path patterns support exact/prefix boundaries and segment globs (`*`, `?`, `**`; bounded to `128` override blocks, `64` paths/block, `8` wildcards/pattern, `512` total rule entries). Any active adjustment prints `uirapia policy: disabled <N> finding(s), overrode severity on <M> finding(s) via uirapia.toml [rules]` to `stderr`.

## Declarative YAML Custom SAST Rules ([ADR 0011](../adr/0011-declarative-yaml-custom-sast-rules.md))

Custom `.yaml` / `.yml` rules reuse the single-pass `Tree-sitter` CST in `uirapia-sast` without external YAML DOM or `OPA/Rego` runtimes. Multi-document (`---`) manifests are supported, and captures resolve in order `@finding` -> `@sink` / `@vuln` -> first non-`_` capture:

```yaml
# SPDX-License-Identifier: Apache-2.0
id: ORG-PY-001
license: Apache-2.0
engine: sast
languages: [python]
severity: high
confidence: high
cwe: CWE-327
owasp: "A02:2021"
message: "Banned legacy `hashlib.md5()` helper invoked."
remediation: "Replace with `hashlib.sha256()`."
references:
  - https://cwe.mitre.org/data/definitions/327.html
prefilters:
  - hashlib.md5
query: |
  (call
    function: (attribute
      object: (identifier) @mod
      attribute: (identifier) @fn) @finding
    (#eq? @mod "hashlib")
    (#eq? @fn "md5"))
```

- **Supported `languages` (11 `Tree-sitter` grammars):** `python` (`py`), `javascript` (`js`, `jsx`), `typescript` (compiles against **both** `.ts`/`.mts`/`.cts` and `.tsx`), `ts` (`.ts`, `.mts`, `.cts` only), `tsx` (`.tsx` only), `go` (`golang`), `rust` (`rs`), `java`, `php`, `c`, `cpp` (`c++`, `cxx`), `ruby` (`rb`).
- **Optional fields:** `references` (URL/doc list exported to `RuleMetadata.references`) and `prefilters` (literal substrings checked prior to CST query execution).
- **Guardrails:** `[rules].dirs` must remain confined inside the workspace root with no symlink traversal; malformed YAML, unknown keys, anchors/aliases, built-in ID collisions, or invalid `Tree-sitter` S-expressions fail loudly with exit code `2`.

## MCP Protocol Tools (`uirapia mcp`)

`uirapia mcp` implements JSON-RPC 2.0 (`2024-11-05`) over `stdio` (`initialize`, `tools/list`, `tools/call`) with zero outbound network access, canonical workspace-root + no-symlink confinement, strict JSON Schemas (`additionalProperties: false` and MCP tool `annotations`: `readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`), non-truncating `sanitize_metadata_field` + `<untrusted_code_snippet>` prompt-injection fencing across all `Finding`, `RuleMetadata`, and `uirapia_sbom` fields, and `2 MiB` serialized response caps (`DEFAULT_MAX_FINDINGS = 200`, max `1,000`).

- **Unified error channels & recovery:** Schema/argument validation errors (non-object `arguments`, unknown keys with typo hints, wrong-typed optional fields, invalid enums/patterns/ranges, or `> 64` plugin args / `> 4 KiB` each) return JSON-RPC **`-32602`**; runtime, confinement, not-found, and oversized-response failures return tool results with **`isError: true`**. Invalid UTF-8 request lines emit **`-32700`** without terminating the server loop, and request lines exceeding `4 MiB` (`MAX_MCP_LINE_BYTES`) emit a JSON-RPC **`-32600`** error frame before exiting with code **`2`**.

| Tool | Required Params | Optional Params | Description |
| :--- | :--- | :--- | :--- |
| `uirapia_scan` | *(none)* | `path` (default `.`), `diff`, `git_history` (`bool` or `"never"\|"auto"\|"always"`; in MCP, boolean `true` maps to `auto` to skip `.git`-less sandboxes, unlike CLI `--git-history` / TOML `git_history = true` which default to `always`), `max_commits` (`int >= 0`, default `500`, `0` = all), `rules_dir` (confined path), `vex_paths` (confined `string[]`, max `32`), `ignore_vendor_vex` (`bool`), `include_chains` (`bool`, default `true`), `max_findings` (`0..=1000`, default `200`), `offset` (`int >= 0`, default `0`) | Run SAST, Secrets, Reachable SCA, and IaC/MCP scan; returns severity-sorted `findings` (with `ssvc`, `ssvc_decision`, `bod_26_04_sla`, and `vex_provenance`), `attack_chains`, `asset_context`, `vex_suppressions` (counts by provenance), `total_findings`, `offset`, `truncated` (plus `response_capped: true` when hitting the `2 MiB` cap), `advisories_status`, and optional `git_history_skipped`/`git_history_note`. |
| `uirapia_explain_rule` | `rule_id` (`1..=128` chars) | `rules_dir` (confined path) | Explain a built-in rule, deterministic attack-chain pattern (`UIRAPIA-CHAIN-001..005`), or workspace/custom rule (`CWE`, `OWASP`, remediation, references; all metadata fields sanitized without truncation). |
| `uirapia_list_rules` | *(none)* | `rules_dir` (confined path), `engine` (`sast\|secrets\|sca\|iac`), `severity` (`info\|low\|medium\|high\|critical`), `language` (`<= 64` chars, alias-aware) | List active built-in rules plus workspace `[rules].dirs` / `rules_dir` custom rules with optional metadata filters. |
| `uirapia_image_scan` | `path` | `vex_paths` (confined `string[]`, max `32`), `ignore_vendor_vex` (`bool`), `include_chains` (`bool`, default `true`), `max_findings` (`0..=1000`, default `200`), `offset` (`int >= 0`, default `0`) | Stream a workspace-confined OCI / `docker save` archive without Docker, optionally applying multi-source VEX overlays and single-workload attack-chain correlation; returns deterministically sorted, paginated `findings`, `attack_chains`, `asset_context`, and `vex_suppressions`. |
| `uirapia_sbom` | *(none)* | `path` (default `.`), `format` (`cyclonedx` \| `openvex`), `with_vex` (`bool`), `include_aibom` (`bool`, default `true`) | Emit sanitized `CycloneDX 1.6` SBOM/AIBOM (with `OmniBOR` `gitoid:blob:sha256` hashes) or `OpenVEX v0.2.0` JSON in `content[0].text` (`<= 2 MiB`) paired with a `SECURITY BOUNDARY` note in `content[1].text`. |
| `uirapia_advisories_status` | *(none)* | `path` (default `.`), `advisory_db` (confined path) | Inspect offline advisory coverage, `KEV`/`EPSS`/Vulnrichment `SSVC` counts, `vulnrichment_status`, and cache freshness (`sync_recommended`). |
| `uirapia_triage_vex` | `fingerprint` (64-hex), `rule_id` (`1..=128`), `status` (`not_affected` \| `under_investigation` \| `fixed` \| `affected`), `justification` (`>= 8` visible chars; for `fixed`, include commit SHA, PR/issue ID, advisory ID, or patched version) | `vex_justification` (`component_not_present` \| `vulnerable_code_not_present` \| `vulnerable_code_not_in_execute_path` \| `vulnerable_code_cannot_be_controlled_by_adversary` \| `inline_mitigations_already_exist`; only valid with `not_affected`, and required whenever suppressing as `not_affected` to prevent bypassing SSVC `act` guards), `ssvc_decision` (`track` \| `track*` \| `track-star` \| `attend` \| `act`), `purl` (`^pkg:`, `<= 512`), `format` (`baseline` \| `openvex`), `baseline_path` (default `.uirapia-baseline.json`) | Persist an audited suppression/triage decision inside a confined non-symlink `.json` file, returning `ssvc_decision`, `bod_26_04_sla`, `vex_provenance: "local_openvex"`, and workspace `asset_context`. |
| `uirapia_list_plugins` | *(none)* | *(none)* | List `SHA-256`-pinned external plugins from `~/.uirapia/plugins/plugins.toml`. |
| `uirapia_run_plugin` | `name` (`^[a-z0-9][a-z0-9_-]{0,47}$`) | `args` (`string[]`, max `64` items, `4 KiB` each, no NUL), `max_findings` (`0..=1000`, default `200`), `offset` (`int >= 0`, default `0`) | Verify `SHA-256`, load workspace `.uirapia-baseline.json` (fail-closed, matching CLI parity), execute a trusted plugin (`120s` timeout), and return sorted, paginated, sanitized findings. |

## LSP Protocol Methods (`uirapia lsp`)

`uirapia lsp` speaks JSON-RPC 2.0 (`LSP 3.17` `TextDocumentSyncOptions` advertising `openClose`, incremental ranged `change: 2`, `save.includeText: true`, and `workspace.workspaceFolders`) over `Content-Length`-framed `stdio` using UTF-16 code-unit columns.

- **Session & confinement limits:** Enforces `matching_root` confinement across `didOpen`/`didChange`/`didSave`, bounded open-document caches (`512` docs / `64 MiB` total), and `1,024` `contentChanges` per event.
- **Enriched diagnostics:** Emits `severity` `1..=4`, `codeDescription.href`, inline `[ssvc: ... | SLA: ...]` and `[chain: ...]` badges, and `data.{fingerprint,severity,confidence,engine,cwe,owasp,remediation,vex_status,vex_provenance,purl,vuln_id,reachable,kev,epss,epss_percentile,ssvc,ssvc_decision,bod_26_04_sla,attack_chains}`.
- **Workspace & config parity:** Honors `[scan].exclude`, `max_file_bytes`, `max_line_bytes` (logging sanitized `window/logMessage` skip warnings), `[context]` (`SSVC v2.1` / `BOD 26-04` SLA), `[chains]` (single-file chains), `.uirapia-baseline.json` / `OpenVEX`, and single-lockfile SCA diagnostics.
- **Live reload & caching:** Caches content-hashed `uirapia.toml` and custom YAML rules for same-tick invalidation, logging config/rule/baseline/cache parse failures to `window/logMessage`.
- Lifecycle: `initialize`, `initialized`, `shutdown`, `exit` (`exit` before `shutdown` exits with code `1`; requests with `id` lacking `method` or after `shutdown` return `-32600`; requests before `initialize` return `-32002`)
- Document synchronization, hover & diagnostics: `textDocument/didOpen`, `textDocument/didChange` (incremental UTF-16 ranged and full-document updates), `textDocument/didSave` (using `params.text`, cached buffer, or workspace-confined disk read; saving `uirapia.toml`/`.uirapia-baseline.json`/`.uirapia-advisories.json`/YAML rules republishes open docs), `textDocument/didClose` -> publishes `textDocument/publishDiagnostics`; `textDocument/hover` (`hoverProvider: true`) performs UTF-16 cursor lookups over cached diagnostics and returns sanitized Markdown (`CWE`, `OWASP`, `SSVC v2.1`/`BOD 26-04` SLA, SCA/VEX context, attack chains, and remediation; ANSI/BiDi stripped and HTML angle brackets escaped, capped at `512` cached hovers/doc and `8` overlapping sections)
- Workspace updates: `workspace/didChangeWorkspaceFolders`, `workspace/didChangeWatchedFiles`

## Stream & Environment Discipline

- Structured outputs (`--format sarif`, `--format json`, `--format cyclonedx`, `--format openvex`, `plugin verify`, and `text` findings) write strictly to `stdout`.
- Scan summaries, empty-state notices (`plugin list` in `text` mode), progress notes, `init` status lines, and centrally sanitized error diagnostics (ANSI CSI/OSC, control chars, and `BiDi` overrides stripped in `main()`) write strictly to `stderr`.
- `NO_COLOR=1`, case-insensitive `TERM=dumb`, or `--color=never` disables all ANSI color sequences (`--color=always` forces ANSI badges), and untrusted `path`, `rule_id`, `vex_status`, `message`, and `snippet` text strips ANSI CSI/OSC escape sequences, control characters, and `BiDi` overrides regardless of color settings.
- `UIRAPIA_PLUGIN_DIR` overrides the default `~/.uirapia/plugins` directory (must be an absolute path without `..`; empty or relative paths are rejected with exit `2`).
