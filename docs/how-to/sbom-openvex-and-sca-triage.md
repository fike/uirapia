# How-To: SBOM Generation (`CycloneDX 1.6`), `OpenVEX v0.2.0` & SCA Triage

<!-- SPDX-License-Identifier: Apache-2.0 -->

This guide provides goal-oriented recipes for syncing live vulnerability telemetry (`OSV.dev`, `FIRST.org EPSS`, `CISA KEV`, `CISA Vulnrichment`), prioritizing alerts with `SSVC v2.1` and **Workspace Import Reachability**, exporting `CycloneDX 1.6` SBOM/AIBOM documents with `OmniBOR` hashes, and managing `.uirapia-baseline.json`, `OpenVEX v0.2.0`, and `OASIS CSAF 2.0` (`--vex`) overlays.

> **New to `EPSS`, `CISA KEV`, `CycloneDX`, or `OpenVEX`?** Read [Signal-Driven SCA, SBOMs, and VEX Triage](../explanation/appsec-concepts-and-glossary.md#2-signal-driven-sca-sboms-and-vex-triage).

---

## 1. Sync Live `OSV.dev`, `EPSS`, `CISA KEV`, and `CISA Vulnrichment` Telemetry

`uirapia scan` runs **100% offline** by default. To enrich your repository's 16 supported lockfile/manifest formats (`Cargo.lock`, `poetry.lock`, `uv.lock`, `requirements*.txt`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `go.mod`, `pom.xml`, `build.gradle`, `build.gradle.kts`, `composer.lock`, `conanfile.txt`, `vcpkg.json`, `Gemfile.lock`) with fresh upstream data:

```bash
# Optional: audit the exact outbound OSV.dev query plan offline (zero network requests, no file writes)
uirapia advisories sync . --dry-run
uirapia advisories sync --image app.tar.zst --dry-run --format json

# Query OSV.dev + FIRST.org EPSS (epss & epss_percentile) + CISA KEV + CISA Vulnrichment SSVC over HTTPS (rustls)
# Writes .uirapia-advisories.json in the current directory
uirapia advisories sync .

# Optional: use a compact pre-indexed SSVC mirror (.json or .json.gz)
uirapia advisories sync . --vulnrichment-url https://mirror.example.org/vulnrichment-ssvc.json.gz

# Optional: query OSV.dev only (skip EPSS, KEV & Vulnrichment SSVC enrichment)
uirapia advisories sync . --no-enrich

# Note: loopback HTTP --api-url skips default public EPSS/KEV/Vulnrichment feeds unless passed explicitly
uirapia advisories sync . --api-url http://127.0.0.1:8080/v1 --kev-url http://127.0.0.1:8080/kev.json

# Optional: stream synced advisories JSON to stdout instead of writing a file
uirapia advisories sync . --output - > advisories.json
```

Inspect offline coverage and cache freshness at any time with zero network calls:

```bash
# Human-readable summary or JSON telemetry (includes sync_recommended & cache_valid)
uirapia advisories status .
uirapia advisories status . --format json
```

### How Cache Freshness, OSV Ranges & CVSS Scoring Work

- **OSV Ecosystem Coverage & Data Sent:** `uirapia advisories sync` sends only `(ecosystem, name, version)` tuples—never source code or file paths—to `OSV.dev` for `cargo`, `npm`, `pypi`, `go`, `maven`, `packagist`, and `rubygems` lockfiles plus allowlisted container OS ecosystems (`Alpine`, `Alpine:v*`, `Wolfi`, `Chainguard`, `Debian`, `Debian:*`, `Ubuntu`, `Ubuntu:*` via `--image`; custom/unknown `/etc/os-release` `ID=` values are withheld as non-public while retained in local SBOMs). A 3-state provenance lattice (`VerifiedPublic`, `UnknownOrigin`, `NonPublicLocalOrPrivate`) prevents unannotated metadata from overriding non-public lockfile verdicts, and all 14 `OSV`-queried workspace lockfile formats (`Cargo.lock`, `poetry.lock`, `uv.lock`, `requirements*.txt`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `Gemfile.lock`, `composer.lock`, `pom.xml`, `build.gradle`, `build.gradle.kts`, and `go.mod`) plus OCI container metadata (`node_modules/*/package.json` checking `"private": true`, custom `publishConfig.registry` without treating `access: "public"` as private, and legacy `_resolved`; plus whiteout-aware sibling correlation for `node_modules/.package-lock.json` and PEP 610 `*.dist-info/direct_url.json`) automatically withhold non-public/local/git/private-registry packages (including `--no-index` / `--extra-index-url`, npm v2 dual-section and `inBundle`/`bundled`, pnpm `resolution:`/`snapshots:`, Yarn Berry `@patch:` `%3A`, Bun `tuple[1]`, multi-remote `GEM` blocks, Packagist `notification-url`, Maven/Gradle `system`/`-SNAPSHOT`/`${...}`, and Go local `replace`, private IPs, and reserved TLDs), while `uirapia advisories sync --image` loads `uirapia.toml` fail-closed. Declare private scopes in `[advisories].exclude_packages` (or `--exclude-package`), allowlist corporate HTTPS virtual proxies in `[advisories].public_registries`, tighten sync with `--only-verified-public`, opt into `GOPRIVATE` via `--respect-goprivate`, or preview the exact outbound query plan offline with `--dry-run [--format text|json]`. Skipped counts print on `stderr` without naming private packages, while all skipped dependencies stay in local CycloneDX SBOMs and offline scans. Workspace C/C++ files (`conanfile.txt`, `vcpkg.json`) use the built-in catalog or a custom `--advisory-db`.
- **Compact `CISA Vulnrichment` SSVC Signals (`ADR 0014`):** `uirapia advisories sync` populates compact 1-byte bit-packed `ssvc` attributes (`exploitation`, `automatable`, `technical_impact`) inside `.uirapia-advisories.json` using targeted CVE 5.1 ADP lookups (`https://raw.githubusercontent.com/cisagov/vulnrichment/develop`, capped at `500` prioritized CVEs) or streaming compact `.json`/`.json.gz` index feeds via `--vulnrichment-url <URL>`. Legacy caches without `ssvc` continue to load cleanly and report `vulnrichment_status: "unenriched"` in `uirapia advisories status` and MCP `uirapia_advisories_status`, while `uirapia scan` stays 100% offline.
- **Multi-Branch OSV Ranges & Unpatched Advisories:** Filters `OSV` `affected[].package`, preserves multi-branch `introduced`/`fixed`/`last_affected`/`limit` intervals unioned with `versions[]` (backward-compatible with legacy `fixed_version`-only JSON), and scopes `GIT`-only hits to the exact queried version. Unpatched advisories store `fixed_version: null` (legacy `"999999.0.0"` sentinels normalize to `None`) and render `"no upstream fix available"`.
- **Exact CVSS v3/v4 Scoring & Advisory Metadata:** Retains all `aliases`, `CVSS` vectors/scores, and `CISA KEV` dates/ransomware metadata. `CVSS` v3.0/v3.1 use exact `FIRST.org` Base Score formulas, and `CVSS` v4.0 uses exact `FIRST.org` `MacroVector` (the official `CVSS v4.0` Base Score lookup table) and severity-distance interpolation for Base vectors.
- **Ecosystem-Scoped Reachability & Container Images:** Workspace reachability scopes imports to each language ecosystem (avoiding cross-language and scoped-npm collisions across `.mts`/`.cts`/`.kt`/`.kts`/`.scala`/`.groovy`, hyphenated C/C++ headers, dotted Python modules, PHP group `use` imports, and generic JVM package segments such as `apache`, `logging`, `util`, `core`, or `client`). Container image scans (`uirapia image`, `uirapia sbom --image`) record `reachability_provenance: "unknown"` (`reachable: null`, `medium` confidence, CycloneDX `in_triage`, OpenVEX `under_investigation`) because source reachability is not analyzed on archives.
- **Dependency Scope Context (`dependency_scope`):** Lockfile parsers that declare lifecycle scopes tag findings and components additively with `prod`, `dev`, `test`, or `optional` (JSON `dependency_scope`, SARIF 2.1.0 `properties.dependency_scope`, CycloneDX 1.6 `uirapia:dependency_scope`) across `composer.lock`, `package-lock.json`, `pnpm-lock.yaml`, `bun.lock`, `poetry.lock`, `uv.lock`, `requirements*.txt`, `pom.xml`, `build.gradle(.kts)`, and `conanfile.txt` (omitted when the lockfile carries no scope metadata, such as `Cargo.lock`, `go.mod`, `yarn.lock`, `Gemfile.lock`, `vcpkg.json`, or OCI OS packages). Duplicates merge with `Prod > Optional > Dev > Test` precedence, and `dev`/`test` scopes **never** suppress or downgrade alerts automatically.
- **Cache Precedence & CI Freshness Gate:** Synced `.uirapia-advisories.json` records override built-in entries for matched CVEs during `uirapia scan`. Missing, stale, or corrupt caches emit a single-line `stderr` notice by default, or fail closed with exit code `2` when `--require-fresh-advisories` / `[advisories].require_fresh = true` is enforced (`--max-advisory-age-hours` defaults to `168` hours / 7 days).
- **`advisories status` & `scan` Threshold Parity:** `uirapia advisories status` shares the same `168h` default (7 days) and `[advisories].max_age_hours` configuration from `uirapia.toml` as `uirapia scan` for `sync_recommended`, fails closed on future cache `mtime` values more than `300s` ahead of system time, and exits `2` on corrupt or symlinked cache JSON.

---

## 2. Prioritize SCA Alerts (`SSVC v2.1` + `BOD 26-04` + Reachability + `KEV` + `EPSS`)

![Multi-Source VEX Precedence and SSVC v2.1 Decision Flow](../assets/ssvc-vex-decision-flow.svg)

Run an offline JSON scan once `.uirapia-advisories.json` is present:

```bash
uirapia scan . --format json
```

Apply this deterministic **SSVC v2.1 & CISA BOD 26-04** triage ladder (configured via optional `[context]` in `uirapia.toml` — see [ADR 0015](../adr/0015-deterministic-ssvc-v2-1-and-cisa-bod-26-04-engine.md)):

```toml
[context]
internet_exposed = true   # default: false
mission_impact = "high"   # "low" | "medium" (default) | "high"
```

```bash
# Gate CI directly on SSVC v2.1 urgency (act | attend | track-star)
uirapia scan . --fail-on-ssvc act
```

| SSVC Decision | CISA BOD 26-04 SLA | Typical Trigger | Recommended Action |
| :--- | :--- | :--- | :--- |
| **`Act`** | `3 days & forensic triage` | `reachable: true` `CISA KEV` / `Active` exploitation with `Total` impact or `Automatable: yes` on medium/high mission assets | Patch/mitigate immediately, run forensic triage, and verify with `uirapia scan .`. Suppressing `Act` as `not_affected` via `uirapia_triage_vex` requires an explicit `vex_justification`. |
| **`Attend`** | `14 days` | Lower-impact `Active`, `PoC`/high-`EPSS` with `Automatable: yes` on exposed/high-mission assets, or high-confidence `Secrets` on exposed assets | Accelerate remediation ahead of normal release cadence; inspect affected call sites. |
| **`Track*`** | `60 days` | Unreachable (`reachable: false`) `CISA KEV` / `Active` CVEs (watch-list floor — never silently dropped to bare `Track`) or elevated `PoC` findings | Verify no dynamic/reflective load, track upstream fix, and document any audited `OpenVEX` assessment. |
| **`Track`** | `fix on scheduled upgrade` | Unreachable non-KEV/non-active transitive dependencies or low-exposure findings | Remediate during routine upgrades or record an `OpenVEX` `not_affected` statement (`vulnerable_code_not_in_execute_path`). |

---

## 3. Generate `CycloneDX 1.6` SBOM/AIBOM & `OmniBOR` Hashes

By default, `uirapia sbom` emits a unified **`CycloneDX 1.6` SBOM + AIBOM** with cryptographic **`SHA-256`** and **`OmniBOR` (`gitoid:blob:sha256`)** hashes ([ADR 0017](../adr/0017-cyclonedx-1-6-aibom-and-omnibor-artifact-hashes.md)):

```bash
# 1. Fast lockfile + AI manifest CycloneDX 1.6 SBOM/AIBOM (skips full source walk; always exits 0)
uirapia sbom . --output bom.cdx.json

# 2. Pure software SBOM without AIBOM components, MCP services, or AI SDK tags
uirapia sbom . --no-aibom --output sbom-only.cdx.json

# 3. Full CycloneDX 1.6 SBOM/AIBOM + embedded reachability-backed VEX assessments
uirapia sbom . --with-vex --output bom-vex.cdx.json

# 4. Include SHA-256 verified external plugins under metadata.tools.components[]
uirapia sbom . --include-plugins --output bom-with-tools.cdx.json

# 5. Equivalent `uirapia sbom` with embedded VEX + baseline filtering (applies to CycloneDX `--with-vex` too)
uirapia sbom . --with-vex --baseline .uirapia-baseline.json --output bom-filtered.cdx.json

# 6. Combine external OASIS CSAF 2.0 / OpenVEX overlays with local baseline triage
#    (add --ignore-vendor-vex to validate --vex fail-closed while ignoring vendor/external suppressions)
uirapia sbom . --with-vex --vex vendor-vex/ --baseline .uirapia-baseline.json --output bom-vex-overlay.cdx.json

# 7. Same via `uirapia scan` (preserves services[], externalReferences, and VEX-annotated vulnerabilities including not_affected/resolved states)
uirapia scan . --format cyclonedx --baseline .uirapia-baseline.json > bom-filtered.cdx.json
```

| Artifact Source | CycloneDX 1.6 Representation | Hashing & Redaction Guarantees |
| :--- | :--- | :--- |
| **Lockfiles** (16 formats) | `metadata.component.externalReferences[]` & `components[].externalReferences[]` (`type: "build-meta"`) | `SHA-256` + `gitoid:blob:sha256` over raw lockfile bytes. |
| **AI/ML SDK Packages** | `components[]` (`uirapia:aibom_kind = "ai-sdk"`, `uirapia:ai_category`) | Classifies `llm-sdk`, `ml-framework`, `inference-runtime`, `agent-framework`, `mcp-sdk` (omitted with `--no-aibom`). |
| **AI Models** | `components[]` (`type: "machine-learning-model"`, `modelCard`) | Extracts allowlisted metadata from HuggingFace `config.json`, Ollama `Modelfile` (ignoring `SYSTEM`/`MESSAGE`), `opencode.json*` (ignoring `options`/`apiKey`), and `.safetensors`/`.gguf`/`.onnx` weights (`unhashed` above `max_file_bytes`; symlinks rejected). |
| **MCP Servers** | `services[]` (`bom-ref`, `endpoints[]`, `authenticated`, `properties[]`) | Strictly drops `env`/`headers` values, raw `args`, URL credentials/queries/fragments, private hosts, and secret path segments; preserves `localhost`/`127.0.0.1`/`[::1]`. |
| **Agent Skills & Instructions** | `components[]` (`type: "file"`, `hashes`, `omniborId`) | Hashes `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `.cursor/rules/*.mdc`; reads bounded `name`/`license` frontmatter only (never raw Markdown body). |
| **OCI Layers & Verified Plugins** | `components[]` (`type: "container"`) / `metadata.tools.components[]` | Streaming RAM layer digests (`uirapia sbom --image`); opt-in verified plugins (`--include-plugins` / `--plugin-dir`). |

### VEX & Overlay Options on `uirapia sbom`

All four flags below require either `--with-vex` or `--format openvex`; passing them on a plain inventory run exits with code `2`:

- **`--advisory-db <FILE>`:** Load a custom offline advisory JSON cache for VEX evaluation.
- **`--baseline <FILE>`:** Apply `.uirapia-baseline.json` or `OpenVEX v0.2.0` suppressions across both `--format openvex` and `--format cyclonedx --with-vex`, emitting VEX-annotated vulnerability states (`not_affected`, `resolved`, `exploitable`, `in_triage`).
- **`--vex <FILE_OR_DIR>`:** Repeatable overlay accepting `OASIS CSAF 2.0` (`csaf_vex`), `OpenVEX v0.2.0`, or `CycloneDX 1.6 VEX` documents with the same precedence rules as `uirapia scan`.
- **`--ignore-vendor-vex`:** Validate every `--vex` input fail-closed (exiting `2` on corrupt or hostile files) while ignoring vendor/external suppressions so only local `--baseline` triage takes effect.

---

## 4. Choose Between `.uirapia-baseline.json` and `OpenVEX v0.2.0`

| Feature | `.uirapia-baseline.json` | `OpenVEX v0.2.0` (`triage.openvex.json`) |
| :--- | :--- | :--- |
| **Best For** | Lightweight team suppressions across **SAST, Secrets, IaC, and SCA** in one repo file | Standards-interoperable VEX exchange with compliance platforms, auditors, or customers |
| **Auto-Discovered by `uirapia scan .`?** | **Yes** (when placed at repository root) | **No** — pass explicitly via `--baseline triage.openvex.json` |
| **Format** | Compact Uirapia baseline JSON (`entries[]`) | Standard OpenVEX v0.2.0 JSON-LD (`@context`, `statements[]`) |
| **MCP Persistence (`uirapia_triage_vex`)** | Default (`format: "baseline"`) | Supported (`format: "openvex"`, refuses overwriting an existing `baseline`-schema file) |

### Export & Re-Import an `OpenVEX v0.2.0` Document

```bash
# Emit reachability-backed OpenVEX v0.2.0 statements (packages not directly imported or transitively linked to an imported parent default to not_affected only when unimported; transitive deps of imported packages emit under_investigation)
uirapia scan . --format openvex > triage.openvex.json
# Or via the sbom subcommand:
uirapia sbom . --format openvex --output triage.openvex.json

# Re-apply reviewed OpenVEX statements as a scan baseline
uirapia scan . --baseline triage.openvex.json --fail-on high
```

### Suppression Status Semantics

When loading either `.uirapia-baseline.json` or an `OpenVEX v0.2.0` document via `--baseline`:
- **`not_affected`** and **`fixed`** suppress matching findings during CI gating (and report the suppressed count explicitly on `stderr`).
- **`under_investigation`** and **`affected`** remain active, preserve their `vex_status` annotation in JSON/SARIF/text output, and continue to trigger `--fail-on`.
- **Canonical Fingerprint Binding (`uirapia/v2` + `v1` fallback):** Every entry binds to the finding's canonical **64-character `SHA-256` hex `fingerprint`**. For `SAST`, `Secrets`, and `IaC`, Uirapia emits line-shift-resilient **`uirapia/v2`** fingerprints (`partialFingerprints["uirapia/v2"]`) with automatic **`uirapia/v1`** fallback so existing `v0.2.x` `.uirapia-baseline.json` and `OpenVEX` files continue matching cleanly (see [Structural Fingerprints (`uirapia/v2`)](../explanation/appsec-concepts-and-glossary.md#24-structural-fingerprints-uirapiav2--why-baselines-survive-line-edits)).
- **Idempotent OpenVEX Note Serialization:** Prior `(uirapia fingerprint: ...)` markers are stripped before sanitizing and capping prose (`1024` chars), then the canonical lowercase marker is appended once. Parsing matches label/hex case-insensitively and scans right-to-left so multi-cycle roundtrips never corrupt suppression.
- **Exact SCA `PURL` Coordinates:** OpenVEX product rules inspect both `products[]` and `subcomponents[].identifiers.purl`, enforcing full `(type, namespace, name, version, qualifiers)` coordinates with `PEP 503` (Python package-name normalization treating `-`, `_`, and `.` equivalently) consecutive `[-_.]+` normalization for PyPI.
- **Strict Validation & Last-Wins Ordering:** Malformed empty-`@` versions are rejected (including in `uirapia_triage_vex`), and deterministic last-wins precedence applies across matching statements.

#### Choosing an `OpenVEX` `vex_justification` Code (Required for `not_affected`)

Whenever suppressing a finding as `status: "not_affected"` via `OpenVEX` or `uirapia_triage_vex`, pick the justification matching your verifiable evidence:

| `vex_justification` | Plain-English Meaning | Example |
| :--- | :--- | :--- |
| `component_not_present` | The vulnerable package or binary is not in the shipped artifact. | Dev-only build tool excluded from the final container image. |
| `vulnerable_code_not_present` | The package is installed, but the vulnerable file/feature was stripped or omitted at build time. | Optional C/C++ module disabled by compile-time feature flag. |
| `vulnerable_code_not_in_execute_path` | The package is present, but no reachable code path executes the vulnerable function. | Transitive library never imported in workspace sources (`reachable: false`). |
| `vulnerable_code_cannot_be_controlled_by_adversary` | Untrusted input cannot reach the vulnerable parameter or condition. | Parser called strictly on signed, static compile-time constants. |
| `inline_mitigations_already_exist` | A documented control already blocks exploitation in this deployment. | Reverse proxy or strict allowlist rejects malformed payloads before reaching the handler. |

### Multi-Source `OASIS CSAF 2.0` (`csaf_vex`) & Precedence (`--vex`)

Uirapia accepts repeatable `--vex <FILE_OR_DIR>` inputs on `uirapia scan`, `uirapia image`, and `uirapia sbom` (when `--with-vex` or `--format openvex` is set), auto-detecting `OASIS CSAF 2.0` (`csaf_vex`), `OpenVEX v0.2.0`, and `CycloneDX 1.6 VEX` documents ([ADR 0016](../adr/0016-multi-source-oasis-csaf-2-0-vex-ingestion-and-precedence.md)):

```bash
# Combine a mixed vendor VEX directory with local analyst triage and emit SARIF suppressions[]
uirapia scan . --vex vendor-vex/ --baseline .uirapia-baseline.json --format sarif -o scan.sarif

# Apply upstream Alpine/Debian/Red Hat CSAF 2.0 advisories to an OCI archive
uirapia image app.tar.zst --vex distro-csaf.json --format sarif -o image.sarif

# Apply the same overlays when emitting CycloneDX 1.6 SBOM/AIBOM with embedded VEX
uirapia sbom . --with-vex --vex vendor-vex/ --baseline .uirapia-baseline.json --output bom-vex.cdx.json

# Strict mode: validate --vex files fail-closed while ignoring vendor/external suppressions
uirapia scan . --vex vendor-vex/ --ignore-vendor-vex --baseline .uirapia-baseline.json
```

| Precedence (Highest → Lowest) | Provenance Label | Source | Behavior |
| :--- | :--- | :--- | :--- |
| `1` | `local_openvex` | Local `.uirapia-baseline.json` / `--baseline` (`uirapia_triage_vex`) | Overrides all upstream vendor and external claims. |
| `2` | `vendor_csaf` | `OASIS CSAF 2.0` (`document.category == "csaf_vex"`) | Resolves `purl` and distro-scoped concrete `cpe` 2.3; intra-document conflicts fail safe (`known_affected` / `under_investigation` beat `fixed` / `known_not_affected`). Skipped when `--ignore-vendor-vex` is passed. |
| `3` | `external_openvex` | External `OpenVEX v0.2.0` / `CycloneDX 1.6 VEX` via `--vex` | Scoped by `PURL` / `bom-ref` / `uirapia:fingerprint`. Skipped when `--ignore-vendor-vex` is passed. |
| `4` | `ast_unreachable` | Uirapia **Workspace Import Reachability** (`reachable: false`) | Annotates active findings with provenance only; never auto-suppresses without an explicit VEX statement. |

Suppressed findings appear in `SARIF 2.1.0` `suppressions[]` (`kind: "external"`, `status: "accepted"`) with `properties.vex_status`, `properties.vex_provenance`, and optional `properties.vex_justification`.

- **Distro-isolated `CPE 2.3` matching:** Concrete `CPE 2.3` rules require non-wildcard `vendor`, `product`, and `version` and enforce OS distro isolation (`redhat` → `rpm`/`redhat`, `debian` → `deb`/`debian`, `alpine` → `apk`/`alpine`), so a Red Hat `known_not_affected` advisory can never suppress an Alpine or Debian container finding for the same CVE.
- **Fail-safe intra-CSAF conflicts:** Within one CSAF document, rules are emitted in increasing-risk order and resolved *last-wins*, so `known_affected` and `under_investigation` always override conflicting `known_not_affected` or `fixed` claims.

### MCP Triage Safety Guardrails (`uirapia_triage_vex`)

When AI agents persist triage decisions via `uirapia_triage_vex`, Uirapia enforces fail-closed write confinement:
- **Cross-Platform Path Confinement:** `baseline_path` must end in `.json`, contain no `..` traversal, and stay inside the canonical workspace root (`ensure_no_symlink_between` resolves OS parent aliases such as `/tmp -> /private/tmp` or Windows `\\?\` prefixes while rejecting any workspace-interior or dangling symlink).
- **Reserved Directories Refused (Case-Insensitive):** Targets inside `.git`, `target`, `node_modules`, `.vscode`, `.claude`, `.cursor`, `.github`, or `.agents` (in any ASCII casing) are blocked.
- **Strict Schema Validation on Existing Files:** Existing `.json` targets are read with a `32 MiB` regular-file cap (`O_NOFOLLOW | O_NONBLOCK` on Unix) and must validate as either Uirapia's strict baseline schema (`entries[]`, rejecting unknown fields on both root and entries) or valid `OpenVEX v0.2.0` (`statements[]`). Arbitrary workspace JSON files (`package.json`, `tsconfig.json`, `.mcp.json`, `{}`) are never overwritten.
- **Atomic No-Symlink Persistence:** Updates are written via `safe_write_file_atomic_no_symlink` (unique sibling temp file + `fs::rename`), preserving existing files if validation fails.

### Audit & Prune Orphaned Suppressions (`uirapia baseline audit`)

After refactoring code or upgrading vulnerable dependencies, run `uirapia baseline audit` to surface stale entries in `.uirapia-baseline.json` or `OpenVEX v0.2.0` documents without modifying disk by default:

```bash
# Read-only CI gate (exits 1 if orphaned entries exist; leaves file untouched)
uirapia baseline audit .
uirapia baseline audit . --baseline triage.openvex.json --format json

# Opt-in atomic cleanup (removes orphaned entries/statements in place via no-symlink rename)
uirapia baseline audit . --prune
uirapia baseline audit . --baseline triage.openvex.json --prune
```

Matching reuses the exact `uirapia/v2` + `v1` fallback fingerprint and `PURL` rules used during scanning, while honoring `uirapia.toml`, `--advisory-db`, and repeatable `--rules`.

### Audited Inline Suppressions (`uirapia:ignore`)

For narrowly scoped, reviewed exceptions directly beside the flagged line, use an explicit rule ID (or comma-separated list up to `16` IDs) and a non-empty justification separated by `--` (minimum `3` characters, capped at `256`):

```javascript
// uirapia:ignore UIRAPIA-JS-001 -- constant expression inside audited sandbox
eval(sandboxCode);
```

- Supported comment markers: `//`, `#`, `-- ` (whitespace after `--`), `/* ... */`, and `<!-- ... -->` (quote-aware; string literals are ignored). Standalone comments suppress the next line; trailing comments suppress the same line.
- **Fail-safe rejections:** Blanket ignores, `*` wildcards, malformed IDs, missing `--`, and reasons shorter than `3` characters leave the finding active. Secrets are never silenced without an explicit rule ID (e.g., `UIRAPIA-SEC-001`), and matched secret values are scrubbed from SARIF snippets and justifications.
- **Audit visibility:** Suppressed items are omitted from `text`/`json` active findings, reported on `stderr` (`N suppressed (M inline)`), and exported in `SARIF 2.1.0` `suppressions[]` with `kind: "inSource"`, `status: "accepted"`, and `properties.comment_line`. Pass `--ignore-inline-suppressions` in strict CI pipelines to force all findings active.

---

## 5. Deduplicate Multiple SARIF Reports (`uirapia merge`)

When combining Uirapia with external scanners (e.g., CodeQL or a custom plugin) before uploading to GitHub Code Scanning:

```bash
uirapia merge uirapia.sarif external.sarif > combined.sarif
```

`uirapia merge` safely combines OASIS SARIF 2.1.0 logs with deterministic normalization:

- **Spec-Compliant Parsing:** Handles optional SARIF fields (defaulting omitted `level` per spec, resolving `ruleIndex`, supporting `markdown`/`id` messages, and accepting logical-only locations).
- **Multi-Driver Isolation:** Preserves distinct per-driver `runs[]` (keeping Uirapia and external scanner runs separate) and collapses same-driver runs.
- **Metadata & Chain Preservation:** Retains `codeFlows`, `relatedLocations`, `suppressions`, `invocations`, and unknown extension properties, while deep-merging `run.properties` and deduplicating `attack_chains` by `attack_chain_id`.
- **URI Normalization & Deduplication:** Normalizes cross-OS and percent-encoded URIs (`\`/`./`/`file://`), deduplicates fingerprinted findings by fingerprint, and keeps distinct unfingerprinted findings keyed by normalized message text.
