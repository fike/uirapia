# ADR 0019: Cross-Ecosystem `OSV.dev` Sync Privacy, Provenance Lattice, and Policy

<!-- SPDX-License-Identifier: Apache-2.0 -->

- **Status:** Accepted
- **Date:** 2027-01-01
- **License:** Apache-2.0

## Context

Issue `#481` (PR `#486`) introduced `OsvQueryEligibility::{Public, NonPublicLocalOrPrivate}` and `skipped_non_public_packages` reporting for `Cargo.lock` so private Rust crates are withheld from `OSV.dev` during `uirapia advisories sync` while remaining in local CycloneDX SBOMs and offline `--advisory-db` scans.

An audit of all outbound sync channels and all 16 workspace lockfile parsers plus 5 OCI container package extractors ([ADR 0008](./0008-streaming-oci-container-image-inspection.md), [ADR 0012](./0012-live-epss-kev-sync-and-pnpm-yarn-lockfiles.md), [ADR 0014](./0014-compact-cisa-vulnrichment-ssvc-index.md)) confirmed:

- **Single package-name egress surface:** `OSV.dev` (`POST /querybatch`, `GET /vulns/{id}`) is the **only** outbound channel that transmits package names and versions. `FIRST.org` EPSS and `CISA Vulnrichment` Option A transmit validated `CVE-*` IDs only; `CISA KEV` and `CISA Vulnrichment` Option B issue static `GET` requests. All core scan/editor/agent commands (`scan`, `image`, `sbom`, `advisories status`, `rules`, `merge`, `lsp`, `mcp`) perform zero network calls ([ADR 0010](./0010-agentic-mcp-triage-and-advisory-telemetry.md)).
- **Incomplete ecosystem coverage:** Only `Cargo.lock` sets `NonPublicLocalOrPrivate`. The remaining 15 lockfiles and 4 OCI-specific extractors still emit `OsvQueryEligibility::Public` (or drop local entries at parse time, omitting them from local SBOMs).
- **2-state dual-source OCI leak:** Because `Public` currently overrides `NonPublicLocalOrPrivate` during deduplication in `osv_sync.rs`, an unannotated `node_modules/*/package.json` or `*.dist-info/METADATA` inside a container image defeats a lockfile's `NonPublicLocalOrPrivate` verdict and leaks the private package to `OSV.dev`.
- **`--image` configuration gap:** `uirapia advisories sync --image` does not load `uirapia.toml`, and `image_cmd.rs`'s `load_image_workspace_config` checks `.is_file()` instead of failing closed via `fs::symlink_metadata`.
- **Concrete parser leaks:** `poetry.lock` flushes `[[package]]` before reading `[package.source]`; `uv.lock` writes inline `source = { ... }` tables that are currently ignored; `package-lock.json` v2 re-emits skipped workspace entries from its legacy `dependencies` tree; `pnpm-lock.yaml` populates `pending` entries even when `parse_pnpm_package_key` rejects a key; `yarn.lock` ignores Classic `resolved` URLs and Berry `@patch:...%3A` percent-encoded protocols; `bun.lock` skips `tuple[1]` registry URLs; `Gemfile.lock` ignores `PATH`/`GIT`/`PLUGIN SOURCE`/`GEM` `remote:` headers; `composer.lock` ignores `notification-url`, `dist.type == "path"`, and `source.url`; `pom.xml` leaks `<scope>system</scope>`, unresolved `${project.version}`, and `*-SNAPSHOT` coordinates; and `parse_os_release` forwards unknown `/etc/os-release` `ID=` values verbatim as `osv_ecosystem`.
- **Corporate pull-through mirrors:** Organizations routing both public and internal packages through Artifactory/Nexus/Verdaccio virtual proxies expose private hosts on every dependency URL, creating a tension between leak prevention and false skips.

Tracking umbrella issue: `#509`.

## Considered Alternatives

1. **Extend the existing 2-state `Public`/`NonPublicLocalOrPrivate` enum with ad-hoc per-parser drops:** Rejected. A 2-state model cannot prevent unannotated OCI metadata (`node_modules/*/package.json`, `.dist-info/METADATA`) from overriding explicit lockfile verdicts without breaking CVE-suppression resistance when two real lockfiles disagree; dropping entries at parse time erases them from local CycloneDX SBOMs and offline scans; and it offers no solution for corporate pull-through mirrors or formats lacking registry metadata (`go.mod`, `pom.xml`, Yarn Berry `@npm:`).
2. **Implicitly read ecosystem auth/config files (`.npmrc`, `.yarnrc.yml`, `pip.conf`, `~/.m2/settings.xml`, `~/.netrc`) and ambient `GOPRIVATE` by default:** Rejected. Reading credential-bearing files expands the secret-exposure surface, introduces non-deterministic behavior dependent on host environment variables, and conflicts with Uirapia's explicit, fail-closed workspace configuration model.
3. **3-state provenance lattice + declarative `[advisories]` policy + strict per-ecosystem classifiers + opt-in `--respect-goprivate` and `--dry-run`:** Chosen. Eliminates dual-source OCI leaks, retains non-public packages in local SBOMs, handles corporate virtual proxies safely, stays 100% deterministic by default, and adds zero third-party dependencies.

## Decision

### 1. Crate Boundaries & Zero New Dependencies

- Changes stay inside `crates/uirapia-core`, `crates/uirapia-sca`, and `crates/uirapia-cli` with **zero new third-party crates** (`Cargo.toml`, `Cargo.lock`, and `deny.toml` remain unchanged, preserving the `< 20 MiB` release binary budget in [ADR 0003](./0003-modular-plugins-and-roadmap.md)).
- All skipped non-public and policy-excluded dependencies remain represented in `ParsedDependency` so local CycloneDX 1.6 SBOMs and offline `--advisory-db` scans retain full inventory while only outbound `OSV.dev` queries are suppressed.

### 2. Three-State Provenance Lattice (`OsvQueryEligibility`)

Upgrade `OsvQueryEligibility` in `crates/uirapia-sca/src/lockfiles.rs` from two states to three:

- `VerifiedPublic` — positive proof of an official public registry (or an operator-declared `public_registries` HTTPS URL).
- `UnknownOrigin` — format or metadata lacks registry origin information (e.g., `go.mod`, `pom.xml`, minimal synthetic `package-lock.json` lacking `resolved`, `node_modules/*/package.json` without `_resolved`/`private`, `*.dist-info/METADATA` without `direct_url.json`, `bun.lock` `""`, `apk`/`deb`).
- `NonPublicLocalOrPrivate` — positive proof of local/workspace/path/VCS/private-registry origin, custom OS distro, or automatic `*-SNAPSHOT` coordinate.

When the same `(ecosystem, name, version)` tuple appears across multiple manifests or container layers, resolve eligibility using a strict 4-tier precedence lattice:

1. **Explicit policy (`exclude_packages` / `--exclude-package` / opt-in `GOPRIVATE`)** always blocks — even overriding `VerifiedPublic` (defends against dependency confusion).
2. **`VerifiedPublic`** overrides `NonPublicLocalOrPrivate` (defends against tampering where a secondary lockfile tries to suppress CVEs of a verified public package).
3. **`NonPublicLocalOrPrivate`** overrides `UnknownOrigin` (closes dual-source OCI leaks where `node_modules/*/package.json` or `*.dist-info/METADATA` lacks registry URLs).
4. **`UnknownOrigin`** is queried when `only_verified_public = false` (default, preserving compatibility with minimal fixtures and formats without registry URLs) and withheld when `only_verified_public = true`.

### 3. `uirapia.toml` `[advisories]` Schema, Matcher Bounds & CLI Contract

Extend the existing `[advisories]` table in `crates/uirapia-core/src/config.rs` (keeping `#[serde(deny_unknown_fields)]`, aligned with `[scan].exclude` in [`docs/reference/cli.md`](../reference/cli.md#configuration-uirapiatoml)):

```toml
[advisories]
require_fresh = false
max_age_hours = 168
exclude_packages = [
  "cargo:acme-*",
  "npm:@acme/*",
  "pypi:acme-*",
  "go:github.com/acme/*",
  "maven:com.acme.*:*",
  "packagist:acme/*",
  "rubygems:acme_*",
  "apk:acme-*",
  "deb:acme-*",
]
public_registries = [
  "https://artifactory.corp.example/api/npm/npm-virtual",
  "https://artifactory.corp.example/api/pypi/pypi-virtual/simple",
]
only_verified_public = false
respect_goprivate = false
```

- **Pattern grammar & closed ecosystem allowlist:** Every entry in `exclude_packages` (and repeatable CLI `--exclude-package <ECO:PATTERN>`) splits on the **first `:`** (avoiding ambiguity with Maven `groupId:artifactId`) and requires an ecosystem prefix in `{cargo (crates.io), npm, pypi, go, maven, packagist, rubygems, apk (alpine), deb (debian, ubuntu), *}`. Unknown prefixes fail closed with exit code `2`.
- **Ecosystem-aware normalization:**
  - `pypi`: PEP 503 collapse (`_`, `.`, `-` → `-`, ASCII lowercase).
  - `cargo`: `_` → `-`, ASCII lowercase.
  - `go`: case-insensitive host, case-sensitive path, matched against full `osv_package` module path (never `go_short_name`).
  - `maven`: ASCII lowercase, matched against full `groupId:artifactId`.
  - `apk` / `deb`: ASCII lowercase, matched against both `local_name` and `osv_name` (covering `Package:` and `Source:` / `o:`).
  - `npm` / `packagist` / `rubygems`: ASCII lowercase.
- **Zero-dependency linear glob matcher:** Iterative two-pointer matcher supporting `*` (including `/` and `:`) and `?` with no regex engine and no recursion. Fail-closed validation bounds: `MAX_EXCLUDE_PATTERNS = 1_024`, `MAX_PATTERN_BYTES = 256`, `MAX_WILDCARDS = 8`.
- **Strict `public_registries` validation:** `MAX_PUBLIC_REGISTRIES = 64`; every URL must parse cleanly via `ureq::http::Uri` as `https://` with exact host, default/explicit valid port, no userinfo `@`, no query string, no fragment, and no control characters. Prefix matching enforces `/` path-segment boundaries so `https://artifactory.corp/npm` never matches `https://artifactory.corp/npm-private`.
- **Fail-closed `--image` configuration loading:** Extract a shared `load_image_workspace_config` helper into `crates/uirapia-cli/src/workspace_ctx.rs` using `fs::symlink_metadata` (replacing `.is_file()` in `image_cmd.rs`) and call it from `advisories_cmd.rs --image` so symlinked or malformed `uirapia.toml` files fail with exit code `2`.
- **CLI flags (`uirapia advisories sync`):**
  - `--exclude-package <ECO:PATTERN>` (repeatable; unioned with `uirapia.toml`).
  - `--only-verified-public` (sets `only_verified_public = true`).
  - `--respect-goprivate` (opts into parsing ambient `GOPRIVATE` globs; ignored by default for determinism).
  - `--dry-run` (computes and renders the exact local query plan in `text` or `json` with zero outbound network requests and without writing `.uirapia-advisories.json`).
- **Telemetry without secondary leakage:** Extend `OsvSyncReport` with `skipped_by_policy_packages` alongside `skipped_non_public_packages` (never printing private package names on `stderr`). When `unique_packages_queried == 0 && skipped_non_public_packages > 0`, print an actionable `stderr` hint referencing `[advisories].public_registries`.

### 4. Per-Ecosystem & OCI Classification Matrix

All registry URL comparisons use strict authority parsing (exact host + scheme, zero userinfo `@`, no substring matching).

| Format / OCI Source | `VerifiedPublic` | `NonPublicLocalOrPrivate` | `UnknownOrigin` |
| :--- | :--- | :--- | :--- |
| `Cargo.lock` | `registry+https://github.com/rust-lang/crates.io-index`, `sparse+https://index.crates.io` (case-insensitive host/scheme, quote-aware `#` stripping) | Missing `source`, `git+...`, alternate registries | — |
| `poetry.lock` | Absent `[package.source]`, or `type = "legacy"` matching `pypi.org/simple` / `pypi.python.org/simple` / `public_registries` | `[package.source]` `directory`/`file`/`git`/`url` or non-PyPI `legacy` (keep `[[package]]` open across `[package.*]`) | — |
| `uv.lock` | Inline `source = { registry = ... }` matching `pypi.org/simple` / `pypi.python.org/simple` / `public_registries` | Missing `source`, `virtual`/`editable`/`directory`/`path`/`git`/`url`/`flat`, private `registry` | — |
| `requirements*.txt` | Explicit `pypi.org/simple` / `public_registries` `--index-url` without `--extra-index-url` | `--no-index`, non-PyPI `--index-url`/`-i`, `--extra-index-url` (mixed file), invalid PEP 503 names (e.g., URLs containing `==`) | Plain `pkg==ver` with no index directive |
| `package-lock.json` | `resolved` on `registry.npmjs.org` / `registry.yarnpkg.com` / `public_registries` (`inBundle`/`bundled` inherit parent) | Root `""`, `link: true`, `"private": true`, protocol versions (`file:`, `git+`, `http(s):`, `workspace:`), private `resolved`; fix v2 `dependencies` re-emission leak | Missing `resolved` without private indicators |
| `pnpm-lock.yaml` | `resolution.tarball` on public npm / `public_registries` | `@file:`/`@link:`/`@workspace:`/`@git`/`@http` (including after `@`), `resolution:` `type: directory`/`type: git`/`directory:`/`repo:`/private `tarball:`; fix `pending` leak; block `snapshots:` promotion | Missing `tarball:` in `packages:` (default `.npmrc` registry) |
| `yarn.lock` | Classic `resolved` on `registry.yarnpkg.com` / `registry.npmjs.org` / `public_registries` | Classic missing/private/git `resolved`; Berry `@workspace:`/`@portal:`/`@link:`/`@file:`/`@https:`/`@http:`/`@git`/`@ssh:`/`@github:`/`@exec:` and non-npm `@patch:` (including `%3A`/`%3a`) | Berry `@npm:` (registry URL lives in `.yarnrc.yml`) |
| `bun.lock` | Explicit `tuple[1]` on public npm / `public_registries` | `tuple[0]` non-registry protocol; non-public, non-string, or oversized `tuple[1]` | `tuple[1] == ""` (default `bunfig.toml` registry) |
| `Gemfile.lock` | `GEM` block with `>= 1` `remote:` and **all** remotes on `rubygems.org` / `index.rubygems.org` / `public_registries` | `PATH`, `GIT`, `PLUGIN SOURCE`, missing/private `remote:` (reset `remotes` on every column-0 header) | — |
| `composer.lock` | `notification-url` on `packagist.org` / `repo.packagist.org` / `public_registries` (and `dist.type != "path"`) | `dist.type == "path"`, relative/file `dist.url`, SSH/local `source.url`, non-Packagist `notification-url` | Missing `notification-url` without private signals (never allowlist `api.github.com` alone) |
| `pom.xml` & `build.gradle(.kts)` | — | `<scope>system</scope>`, `<systemPath>`, missing `<groupId>`, unresolved `${...}` placeholders, mid-string `$` interpolation, automatic `*-SNAPSHOT` (case-insensitive) | Other coordinates (policy handles `com.acme.*`) |
| `go.mod` | — | Local `replace` (`./`, `../`, `/`, `\`, `.`, `..`, Windows drives), dotless hosts, RFC 1918/loopback/link-local/CGNAT IPs, reserved/private TLDs (`.local`, `.internal`, `.localhost`, `.lan`, `.home.arpa`, `.corp`, `.invalid`, `.test`, `.example`), opt-in `GOPRIVATE` | Public-looking module paths (never forge-allowlist due to vanity domains) |
| `conanfile.txt` & `vcpkg.json` | — | N/A — `map_osv_ecosystem("cpp")` returns `None` (never sent to `OSV.dev`) | — |
| OCI `apk` / `deb` | — | Unknown/custom `/etc/os-release` `ID=` (allowlist only `Alpine`, `Alpine:v*`, `Wolfi`, `Chainguard`, `Debian`, `Debian:*`, `Ubuntu`, `Ubuntu:*`) | Supported OS distro packages (policy handles internal `.apk`/`.deb`) |
| OCI `node_modules/*/package.json` | Legacy `_resolved` on public npm / `public_registries` | `"private": true`, custom non-public `publishConfig.registry` (never `access: "public"`), non-public `_resolved`, or sibling `node_modules/.package-lock.json` verdict | Otherwise (defer to lockfile via 3-state lattice) |
| OCI `*.dist-info/METADATA` | — | Correlated sibling PEP 610 `*.dist-info/direct_url.json` (`dir_info`, `vcs_info`, non-PyPI `url`), respecting OCI whiteouts and `LayerMemoryBudget` | Absent `direct_url.json` (defer to lockfile via 3-state lattice) |

### 5. STRIDE Threat Model Summary

Aligned with [`docs/security/threat-model.md`](../security/threat-model.md) and [`docs/security/assurance-case.md`](../security/assurance-case.md):

- **Spoofing:** Strict `ureq::http::Uri` authority checks block `https://registry.npmjs.org.evil.com` and `https://user:pass@registry.npmjs.org` bypasses; `exclude_packages` overrides `VerifiedPublic` to mitigate dependency confusion.
- **Tampering:** `VerifiedPublic` defeats `NonPublicLocalOrPrivate` to prevent CVE suppression via tampered sub-lockfiles; `stderr` always reports skipped counts; `load_image_workspace_config` rejects symlinked `uirapia.toml` files via `fs::symlink_metadata`.
- **Repudiation:** Unknown ecosystem prefixes, malformed globs, invalid `public_registries` URLs, and unknown TOML keys fail closed with exit code `2`.
- **Information Disclosure:** 3-state lattice closes dual-source OCI leaks; `stderr` prints aggregate counts only (never private package names); lockfile URLs are discarded after classification; credential files (`.npmrc`, `.yarnrc.yml`, `pip.conf`, `.netrc`) are never read.
- **Denial of Service:** Iterative linear glob matcher and explicit count/length/wildcard caps prevent backtracking DoS; new lockfile/OCI parsers inherit `MAX_LOCKFILE_DEPENDENCIES`, `MAX_KEY_BYTES`, and `LayerMemoryBudget` with `fuzz_lockfiles_and_tar.rs` coverage.
- **Elevation of Privilege / Agent Hijacking:** `uirapia mcp` stays 100% offline ([ADR 0010](./0010-agentic-mcp-triage-and-advisory-telemetry.md)); `public_registries` never redirects sync HTTP endpoints or spawns subprocesses.

### 6. Phased Atomic Delivery Plan (`Refs #509`)

Each phase maps to one atomic issue and one focused, `git revert`-safe PR:

| Phase | Issue | Deliverable |
| :---: | :---: | :--- |
| 1 | `#510` | **ADR 0019** and navigation parity (`docs/SUMMARY.md`, `docs/README.md`, `README.md`, `docs/explanation/roadmap.md`) |
| 2 | `#511` | `uirapia-core` `[advisories]` policy & linear glob matcher, `uirapia-sca` 3-state lattice, `uirapia-cli` fail-closed `--image` config & CLI flags |
| 3 | `#512` | Python origin classifiers (`poetry.lock`, `uv.lock`, `requirements*.txt`) |
| 4 | `#513` | JS/TS origin classifiers (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`) |
| 5 | `#514` | Ruby, PHP, Maven/Gradle, Go & `Cargo.lock` hardening (`Gemfile.lock`, `composer.lock`, `pom.xml`, `build.gradle`, `go.mod`) |
| 6 | `#515` | OCI distro allowlist & container provenance (`node_modules/*/package.json`, `.package-lock.json`, PEP 610 `direct_url.json`) |
| 7 | `#516` | Offline `--dry-run` query-plan audit mode for `uirapia advisories sync` |

## Consequences

- **Positive:** Closes private-package leakage across all `OSV.dev`-queried ecosystems and OCI images without sacrificing local SBOM completeness, binary size (`< 20 MiB`), single-pass $O(F + R)$ performance, or offline-by-default operation.
- **Trade-offs / Risks:** Organizations using corporate pull-through proxies (Artifactory/Nexus) or regional mirrors must declare them in `[advisories].public_registries` (paired with `exclude_packages` for mixed virtual repos) to avoid skipping mirrored public packages. Inherent format blind spots without registry metadata (Yarn Berry `@npm:`, pnpm/Bun global default registries, Go/Maven corporate namespaces, private-index Python wheels) require explicit `exclude_packages` patterns or `only_verified_public = true` (plus opt-in `--respect-goprivate`).
- **Security & License Impact:** Zero new dependencies (`deny.toml` unchanged; Apache-2.0 only). Mitigates `CWE-200` (private package metadata disclosure), `CWE-400` (glob/parser DoS), and `CWE-59` (symlinked config load in `--image`). Documentation updates follow in Phases 2–7 across `docs/reference/cli.md`, `docs/how-to/sbom-openvex-and-sca-triage.md`, `docs/security/threat-model.md`, and `docs/security/assurance-case.md`.
