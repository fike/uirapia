<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR 0017: CycloneDX 1.6 AIBOM Components and OmniBOR (`gitoid:blob:sha256`) Artifact Hashes

- **Status:** Accepted
- **Date:** 2026-12-26
- **Deciders:** Uirapia maintainers
- **License:** Apache-2.0

## Context

Per [Issue #25](https://github.com/fike/uirapia/issues/25), EU Cyber Resilience Act (CRA, mandatory from 2027) compliance and AI-era PSIRT guidance (CERT.br 2026) require both **AI Bill of Materials (`AIBOM`)** visibility and cryptographic artifact identification (**`OmniBOR`** `gitoid:blob:sha256` alongside `PURL` and `CPE`).

Uirapia already parses 16 lockfile/manifest formats, AI/ML SDK ecosystems (`openai`, `anthropic`, `transformers`, `vllm`, `langchain`, `@modelcontextprotocol/sdk`, etc.), agent manifests (`mcp.json`, `opencode.json*`, `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `.cursor/rules/*.mdc`), streaming OCI container layers, and `SHA-256`-pinned subprocess plugins in a single pass. Extending `uirapia sbom`, `uirapia scan --format cyclonedx`, `uirapia image`, and MCP `uirapia_sbom` yields unified **SBOM + AIBOM** provenance with cryptographic artifact hashes without introducing any external tools or dependencies.

Constraints:

- **Zero New Third-Party Cargo Crates:** Reuse existing `sha2`, `serde`, `serde_json`, and `uirapia-core` (`Cargo.toml`, `Cargo.lock`, and `deny.toml` unchanged) to stay well under the `< 20 MiB` release binary budget.
- **Single-Pass Performance:** Reuse already-read file buffers (`O(F + R)` during `scan`, `O(L + A)` on fast `uirapia sbom`) and stream OCI layers once without buffering whole layers in memory.
- **Strict STRIDE Redaction:** Never serialize credentials, environment variable values, `Authorization` headers, raw CLI arguments, URL userinfo/query/fragment/private hosts/secret path segments, or raw Markdown/prompt bodies into emitted AIBOMs.
- **Hermeticity & Symlink Safety:** Bound JSON nesting depth, entries per file, and binary weight hashing (`max_file_bytes`); reject symlinks and concurrent file replacements (`O_NOFOLLOW | O_NONBLOCK`, `(dev, ino)`, exact-length checks); keep plugin registry inspection opt-in (`--include-plugins` / `--plugin-dir`).

## Considered Alternatives

1. **Option A — External CycloneDX / OmniBOR Crates:** Add third-party `cyclonedx-bom` or `gitoid` crates. **Rejected:** Expands dependency tree, license-audit surface, and release binary footprint when `sha2` and `serde_json` already cover the exact requirements cleanly.
2. **Option B — Emit Lockfiles as Top-Level Components & Raw MCP Metadata:** Record lockfiles directly inside `components[]` and copy MCP `env`, `args`, or `url` fields verbatim. **Rejected:** Inflates package counts, conflates lockfile digests with compiled library digests, and risks severe credential disclosure in CI/audit artifacts.
3. **Option C — Zero-Dependency `OmniBOR` Core + Allowlist-Only Redacted `AIBOM` Extractor + Full `CycloneDX 1.6` Mapping:** Streaming `SHA-256` + `gitoid:blob:sha256` helpers in `uirapia-core`, strict allowlist extractor in `uirapia-iac`, lockfile & streaming OCI layer provenance in `uirapia-sca`, full CycloneDX 1.6 `hashes` / `omniborId` / `externalReferences` / `modelCard` / `services` / `metadata.tools.components` emission in `uirapia-sarif`, default-enabled AIBOM with `--no-aibom` opt-out and opt-in `--include-plugins` / `--plugin-dir` on `uirapia sbom`, plus `include_aibom` on MCP `uirapia_sbom`. **Selected.**

## Decision

1. **OmniBOR (`gitoid:blob:sha256`) Primitives (`uirapia-core::omnibor` & `fs_safe`):**
   - Compute `SHA-256` of raw bytes alongside Git-compatible SHA-256 blob object ID: `SHA-256("blob <byte_len>\0" || raw_bytes)`, formatted as `gitoid:blob:sha256:<64-lowercase-hex>`.
   - Provide `ArtifactDigests`, `StreamingArtifactHasher` (fails closed if `bytes_hashed != expected_len`), `compute_artifact_digests_bytes`, `compute_sha256_hex_bytes`, `compute_omnibor_gitoid_bytes`, `is_valid_omnibor_gitoid`, and `compute_file_artifact_digests` (`O_NOFOLLOW | O_NONBLOCK`, `(dev, ino)` verification, exact-length TOCTOU guard).

2. **Backward-Compatible SBOM/AIBOM Domain Model (`uirapia-core::sbom`):**
   - Add `SbomComponentType::File` (`"file"`).
   - Add `SbomProperty`, `SbomExternalReference`, `SbomModelCard`, `SbomService`, and `SbomToolComponent`.
   - Extend `SbomComponent` with `properties`, `external_references`, and `model_card`, and extend `SbomReport` with `services`, `root_external_references`, and `tool_components`. All new fields use `#[serde(default, skip_serializing_if = ...)]` to remain 100% compatible with `v0.3.x` JSON.

3. **CycloneDX 1.6 Schema Mapping (`uirapia-sarif::cyclonedx`):**
   - **Software & AI/ML SDK Packages:** `components[]` (`type: "library"`) with `PURL`, lockfile `externalReferences[]` (`type: "build-meta"`, `url: "gitoid:blob:sha256:..."`, `hashes: [SHA-256]`), and opt-out-able AI SDK tags (`uirapia:aibom_kind = "ai-sdk"`, `uirapia:ai_category = "llm-sdk" | "ml-framework" | "inference-runtime" | "agent-framework" | "mcp-sdk"`).
   - **AI Models:** `components[]` (`type: "machine-learning-model"`) with structured `modelCard.modelParameters` (architecture family, model architecture, task, learning type, datasets, input/output formats) extracted from HuggingFace `config.json`, Ollama `Modelfile`, declared `opencode.json*` models, and local `.safetensors` / `.gguf` / `.onnx` weight files (hashed within `max_file_bytes`, inventoried as `unhashed` when larger, symlinks rejected).
   - **MCP Servers:** `services[]` with deterministic `bom-ref`, `endpoints[]` (strictly sanitized), `authenticated`, `externalReferences[]` pointing to the declaring manifest's `gitoid:blob:sha256`, and non-secret properties (`uirapia:mcp_transport`, `uirapia:mcp_command` basename, optional safe `uirapia:mcp_package`, `uirapia:mcp_pinned`, `uirapia:mcp_arg_count`, `uirapia:mcp_env_keys`, `uirapia:mcp_header_names`, optional `uirapia:mcp_enabled` / allowlisted `uirapia:mcp_tools`).
   - **Agent Skills & Instructions:** `components[]` (`type: "file"`, group `"agent-skill"` or `"agent-instructions"`) with content-addressed `version: "sha256:<12-hex>"`, `hashes: [SHA-256]`, `omniborId: ["gitoid:blob:sha256:..."]`, `externalReferences[]`, and bounded frontmatter `name`/`license` only (no raw Markdown body text).
   - **OCI Container Layers:** `components[]` (`type: "container"`, `ecosystem: "oci"`) streamed directly in RAM with exact compressed/raw outer layer `SHA-256` and `gitoid:blob:sha256`, mirrored into `metadata.component.externalReferences[]`.
   - **Zero-Trust Plugins (Opt-In):** When `--include-plugins` or `--plugin-dir <DIR>` is passed, verified `SHA-256` plugin binaries emit under `metadata.tools.components[]` with `hashes`, `omniborId`, `externalReferences`, and `uirapia:plugin_verified = "true"`.
   - **Dependency Graph:** Include service `bom-ref`s in root `dependencies[0].dependsOn` with a `dependencies[]` node per service, and fold `services`, `tool_components`, and artifact hashes into the deterministic `serialNumber` (`urn:uuid:...`).

4. **Strict STRIDE Redaction Guarantees (`uirapia-iac::aibom`):**
   - Never read or serialize `env`, `environment`, or `headers` values; emit sorted allowlisted key/header names only (dropping secret-like keys).
   - Never serialize raw MCP `args` arrays; emit `uirapia:mcp_arg_count`, executable basename, and validated safe package specs only.
   - `sanitize_aibom_endpoint_url` permits only `http`/`https`/`ws`/`wss`, strips userinfo (`...@`), query strings (`?...`), and fragments (`#...`), redacts RFC 1918 / link-local / CGNAT / unspecified / IPv6 ULA/link-local hosts and internal TLDs (`.internal`, `.local`, `.corp`, `.lan`, `.home`, `.intranet`, `.private`) to `<redacted-private-host>` (preserving `localhost`, `127.0.0.1`, `[::1]`), and scrubs secret-looking path segments to `<redacted>`.
   - Ignore `provider.<id>.options` / `apiKey` / `baseURL` / `headers` inside `opencode.json*`, ignore `SYSTEM` / `MESSAGE` / `PROMPT` / `TEMPLATE` / `PARAMETER` in `Modelfile`, and never ingest Markdown body prose from `SKILL.md` / `AGENTS.md` / `CLAUDE.md`.
   - Run cross-engine `uirapia_secrets::scrub_secrets` over all non-hash/non-gitoid text fields as defense in depth before serialization.

5. **CLI & MCP Surface:**
   - `uirapia sbom`: AIBOM enabled by default; `--no-aibom` opts out (preserving lockfile components and `OmniBOR` `externalReferences`); `--include-plugins` and `--plugin-dir <DIR>` opt into verified plugin `metadata.tools.components[]` (failing closed with exit `2` on tampered plugins or missing/invalid explicit dirs).
   - `uirapia scan --format cyclonedx` and `uirapia image --format cyclonedx`: include `services`, `root_external_references`, and `tool_components` from `SbomReport`; `uirapia image` stderr `N package(s)` excludes `container` layer components so package counts remain semantically accurate.
   - MCP `uirapia_sbom`: adds optional boolean `include_aibom` (default `true`, strict JSON Schema `additionalProperties: false`, `-32602` on wrong type) while preserving `<untrusted_code_snippet>` / `SECURITY BOUNDARY` framing and `2 MiB` cap.

6. **Resource & Security Bounds:**
   - `MAX_AIBOM_JSON_DEPTH = 64` (linear byte-level pre-check before `serde_json::from_str`)
   - `MAX_AIBOM_ENTRIES_PER_FILE = 256`
   - `SKILL.md` frontmatter bounded to `<= 4 KiB`; model IDs allowlisted (`1..=128` `[A-Za-z0-9._:/@-]`)
   - Binary model weights hashed only when `size <= max_file_bytes` (default `4 MiB`); larger weights are inventoried as `unhashed` without reading bytes into RAM
   - Symlinks rejected across workspace manifests, weight files, and plugin binaries

## Consequences

- **Positive:**
  - Single offline binary emits CRA-ready `CycloneDX 1.6` SBOM + AIBOM with cryptographic `SHA-256` and `OmniBOR` (`gitoid:blob:sha256`) hashes across lockfiles, AI models, MCP services, agent skills, OCI layers, and verified plugins.
  - Zero new Cargo crates; minimal binary size and runtime overhead.
- **Trade-offs / Risks:**
  - Large binary model weight files (`> max_file_bytes`) are recorded as `unhashed` with their exact byte size rather than read into memory during routine scans.
  - Unstructured prose fields (`Modelfile` `SYSTEM`, `SKILL.md` bodies, MCP `args`) are intentionally excluded to prevent credential leakage and indirect prompt injection.
- **Security & License Impact:**
  - **Supply Chain (`Cargo.lock` / `deny.toml`):** Zero new third-party Cargo crates; `deny.toml` and `Apache-2.0` unchanged.
  - **Threat Model ([`threat-model.md`](../security/threat-model.md)):** Prevents Information Disclosure from agent manifests, URL credentials, private hosts, and prompts; enforces depth, entry, size, symlink, and TOCTOU bounds; preserves opt-in plugin hermeticity.
