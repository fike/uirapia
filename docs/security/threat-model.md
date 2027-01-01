# Uirapia Threat Model (STRIDE)

<!-- SPDX-License-Identifier: Apache-2.0 -->

Uirapia scans **untrusted source trees, lockfiles, Git histories, OCI container archives, custom YAML rule packs, external SARIF/OpenVEX inputs, and HTTPS advisory feeds**, executes operator-pinned subprocess plugins, and exposes findings to **human terminals, IDEs (`lsp`), and AI Code Agents (`mcp`)**. Every input from a scanned workspace or archive is treated as adversarial. For security requirements, trust boundaries, and weakness mitigations, see also the formal [`Security Assurance Case & Requirements`](./assurance-case.md).

## 1. STRIDE Overview

| STRIDE Category | Primary Threat Vector | Core Mitigation |
| :--- | :--- | :--- |
| **Spoofing** | Malicious baselines, OpenVEX/CSAF vendor feeds, or custom YAML rules shadowing `UIRAPIA-*` IDs. | Explicit suppression counts on `stderr`, 64-hex `SHA-256` fingerprints (plus optional `PURL` / distro-isolated concrete `CPE 2.3`), explicit `vex_provenance` (`local_openvex`, `vendor_csaf`, `external_openvex`, `ast_unreachable`), fail-safe intra-CSAF conflict ordering, `--ignore-vendor-vex` strict mode, strict rejection of reserved `UIRAPIA-` or colliding custom rule IDs (`exit 2`), mandatory `vex_justification` on `not_affected` suppressions, and verifiable remediation evidence (commit SHA, PR/issue ID, advisory ID, or patched version) on `fixed` suppressions via `uirapia_triage_vex`. |
| **Tampering** | Symlink/Tar-Slip escapes, dangling-symlink overwrites, cache TOCTOU or future-`mtime` spoofing, and out-of-root MCP writes. | Canonical workspace confinement, `O_NOFOLLOW \| O_NONBLOCK` bounded reads, atomic no-symlink writes, in-memory OCI streaming, and strict `uirapia_triage_vex` path/schema checks (see Section 2). |
| **Repudiation** | Silent CI pass when config, rules, or `max_file_bytes = 0` / `max_line_bytes = 0` fail, or when files are skipped. | Distinct exit codes (`1` findings, `2` CLI/config/rule error, `3` internal error), fail-closed `#[serde(deny_unknown_fields)]` schema validation, and explicit `stderr` skip warnings/counts (plus LSP `window/logMessage` warnings) whenever `[scan].max_file_bytes` or `[scan].max_line_bytes` skips a non-excluded file. |
| **Information Disclosure** | Leaking raw secret values in SARIF, logs, terminal output, AIBOMs, LLM context windows, or internal package names during `advisories sync`. | Mandatory `redact_secret` masking, uniform cross-engine `scrub_secrets` across SAST, SCA, IaC, `uirapia image`, `SbomReport`, and plugin outputs (no unredacted bypass flag), filtering non-public `Cargo.lock` packages (workspace/path, Git, private registries) before querying `OSV.dev`, plus allowlist-only AIBOM extraction stripping MCP `env`/`headers` values, raw `args`, URL credentials/queries/fragments/private hosts, `opencode` `options`/`apiKey`, `Modelfile` prompts, and Markdown bodies. |
| **Denial of Service** | Pathological AST/YAML/HCL/JSONC, FIFOs, archive/Zstd bombs, `.git` diff stalls, or ReDoS. | Linear-time DFA regexes, bounded regular-file/HTTP/stdio readers, cumulative archive decompression budgets, and bounded custom rule execution (see Section 3). |
| **Elevation of Privilege / Agent Hijacking** | Indirect prompt injection, MCP tool poisoning, SSRF/redirects, hostile `.git/config`, workspace-planted plugins, or ANSI/BiDi spoofing. | Control/ANSI/BiDi stripping, URL/ID allowlists with redirect blocking, `<untrusted_code_snippet>` fencing, `SHA-256`-pinned user plugin registry, and hardened shell-free Git flags (see Section 4). |

## 2. Tampering & File-System Confinement Controls

- **Canonical Workspace Confinement:** Rejects intermediate workspace symlinks via `has_symlink_between` / `ensure_no_symlink_between` (anchored on the shortest ancestor canonicalizing to `root` so OS parent symlinks such as `/tmp -> /private/tmp` work safely while interior symlinks fail closed).
- **Custom Rule Packs:** `uirapia.toml` `[rules].dirs` stays confined inside `workspace_root` with per-component `symlink_metadata` rejection; CLI `--rules` packs also reject symlinks.
- **Safe Reads & Writes:** Opens untrusted files via `read_bounded_regular_file` / `open_regular_file_for_read` (`O_NOFOLLOW | O_NONBLOCK` on Unix + `is_file()` + `(dev, ino)` verification) and fails closed on `mtime > now + 300s`. Writes use `create_dir_all_no_symlink` and `safe_write_file_atomic_no_symlink` (checking `symlink_metadata` on live and dangling symlinks, writing a unique `O_CREAT | O_EXCL` sibling temp file with optional mode, and renaming atomically).
- **Archive, AIBOM & MCP Write Guards:**
  - Streams OCI/Docker archives strictly in memory with zero disk extraction (`normalize_archive_path` rejects `..`/root escapes).
  - Hashes local model weight files (`.safetensors`, `.gguf`, `.onnx`) with `ensure_no_symlink_between` + `O_NOFOLLOW | O_NONBLOCK` + `(dev, ino)` + exact-length TOCTOU verification (`unhashed` above `max_file_bytes`).
  - Keeps plugin registry hashing strictly opt-in (`--include-plugins` / `--plugin-dir`).
  - Restricts `uirapia_triage_vex` writes strictly to non-symlinked `.json` files inside the canonical workspace root outside `.git`/`target`/`node_modules`.
- **Secret Snippet Minimization:** Rules over long/minified lines (`UIRAPIA-PHP-005`, `UIRAPIA-MCP-001`, `UIRAPIA-IMG-002`/`003`) synthesize minimal masked snippets so sibling credentials, PEM bodies, and inline HTTP auth headers never leak verbatim.

## 3. Resource Bounds & DoS Mitigations

### 3.1. Regular-File, VEX / CSAF & Minified-Line Bounds

| Surface | Enforced Bounds & Controls |
| :--- | :--- |
| **Regular-file reads** (`read_bounded_regular_file`) | `O_NONBLOCK` FIFO guard + `is_file()` + `.take(max + 1)`: `uirapia.toml` (`1 MiB`), baselines/OpenVEX/CSAF (`MAX_BASELINE_BYTES = 32 MiB`), `uirapia merge` (`MAX_SARIF_INPUT_BYTES = 64 MiB`), plus workspace `max_file_bytes`. |
| **Multi-source `--vex` / `CSAF 2.0`** | Single-pass `parse_vex_document_auto` + `Baseline::from_json_value`; `MAX_VEX_JSON_DEPTH = 64`, `MAX_VEX_DIR_DEPTH = 8`, `MAX_VEX_FILES = 256`, `MAX_VEX_DIR_ENTRIES = 4_096`; no-symlink checks and fail-closed validation even under `--ignore-vendor-vex`. |
| **`CSAF 2.0` tree & relationship caps** | `MAX_CSAF_BRANCH_DEPTH = 32`, `MAX_CSAF_PRODUCT_NODES = 100_000`, `MAX_CSAF_RELATIONSHIPS = 100_000`, `MAX_CSAF_RELATIONSHIP_HOPS = 8`, `MAX_CSAF_IDS_PER_PRODUCT = 256`, `MAX_CSAF_TOTAL_RESOLVED_IDS = 200_000`, `MAX_CSAF_RELATIONSHIP_VISITS = 200_000`, `MAX_CSAF_NOTE_BYTES_PER_PRODUCT = 1_024`, `MAX_CSAF_NOTE_UPDATES_PER_VULN = 100_000`, `MAX_CSAF_RULES = 200_000`. |
| **Minified-line guard** (`--max-line-bytes`) | Opt-in `[scan].max_line_bytes` (disabled by default to prevent single-line minification evasion; `0` exits `2`). Skips pathological single-line bundles in `O(n)` zero-allocation time and reports skips on `stderr` / LSP `window/logMessage`, paired with `stderr`-only `--slow-files-ms <MS>`. |

### 3.2. Parser, Engine, Custom Rule & Attack-Chain Bounds

| Engine / Parser | Enforced Bounds & Controls |
| :--- | :--- |
| **Regex, IaC & Lockfiles** | Linear-time DFA regexes (`regex`/`aho-corasick`, `64 KiB` per-pattern lazy DFA cache bound on secret regexes); zero-DOM IaC stacks (`MAX_YAML_DEPTH = 32`, `MAX_HCL_DEPTH = 64`); YAML block-scalar & heredoc bounds; `MAX_LOCKFILE_DEPENDENCIES = 100_000`, `MAX_KEY_BYTES = 512`, `MAX_BUN_LOCK_BYTES = 16 MiB`, `MAX_JSONC_DEPTH = 64`. |
| **AIBOM Extraction** | `MAX_AIBOM_JSON_DEPTH = 64`, `MAX_AIBOM_ENTRIES_PER_FILE = 256`, `<= 4 KiB` skill frontmatter, allowlisted model IDs `<= 128` chars. |
| **Attack-Chain Correlation** ($O(N)$) | `MAX_CORRELATION_INPUT_FINDINGS = 50_000`, `MAX_BUCKETS = 256`, top-2 representatives per `(scope, role)`, `DEFAULT_MAX_ATTACK_CHAINS = 64`, `MAX_ATTACK_CHAINS_CAP = 256`, `MAX_CHAIN_STEPS = 4`, `MAX_RELATED_LOCATIONS_PER_RESULT = 16`. Individual severities and fingerprints stay immutable; `CAP_CREDENTIAL` excludes `low`-severity and `low`-confidence (docs/tests/`#[cfg(test)]`) findings so example/test credentials never trigger `Act` chains. |
| **AST & Runtime** | Configurable max file size, `MAX_AST_DEPTH = 256`, `LARGE_AST_THRESHOLD_BYTES = 256 KiB` / `MAX_CONCURRENT_LARGE_ASTS = 8` ephemeral-parser concurrency gate, bounded Rayon threadpool (`MAX_DEFAULT_SCAN_THREADS = 20`, overridable via `RAYON_NUM_THREADS`), and `proptest`/`cargo-fuzz` gates. |
| **Custom YAML SAST Rules** | `MAX_RULE_FILE_BYTES = 256 KiB`, `MAX_QUERY_BYTES = 32 KiB`, `MAX_BLOCK_SCALAR_BYTES = 64 KiB`, `MAX_CUSTOM_RULES = 512`, `MAX_RULE_FILES = 512`, `MAX_RULE_DIR_ENTRIES = 4096`, `MAX_RULE_DIR_DEPTH = 8`, `O_NOFOLLOW` single-open reads, duplicate-key/anchor-alias/unsupported-predicate rejection, `QueryCursor::set_match_limit(1024)`, `MAX_RULE_FILE_MATCHES = 1024`, and `QueryCursorOptions::progress_callback` budget. |

### 3.3. Git Streaming, OCI Archive & Network/Protocol Bounds

| Channel | Enforced Bounds & Controls |
| :--- | :--- |
| **`.git` History (`git log`)** | `MAX_DIFF_LINE_BYTES = 64 KiB`, `MAX_HUNK_BYTES = 256 KiB` (1-line overlap), default `500`-commit cap, concurrent `stderr` draining (`MAX_STDERR_BYTES = 8 KiB` retained to EOF), RAII child kill/wait guard. |
| **Git `--diff` Enumeration** | `MAX_GIT_DIFF_STDOUT_BYTES = 16 MiB`, `MAX_GIT_STDERR_BYTES = 8 KiB` with concurrent `stderr` draining and RAII child kill/wait guard. |
| **OCI Archive Streaming** | `open_regular_file_for_read` (`O_NONBLOCK` + `is_file()`, plus `O_NOFOLLOW` + `(dev, ino)` in MCP); `MAX_ZSTD_WINDOW_BYTES = 32 MiB`, `MAX_ZSTD_SKIPPABLE_FRAME_BYTES = 16 MiB`, `MAX_ZSTD_SKIPPABLE_FRAMES = 1_024`, multi-frame Zstd + RFC 8878 skippable frames. |
| **OCI Tar & Layer Budgets** | `MAX_TAR_ENTRIES = 100_000`, `MAX_SCANNED_LAYERS = 256`, `MAX_BLOB_ALIASES = 4_096` (charged to RAM cap), shared `8 GiB` outer/inner budget, `100:1` ratio after `4 MiB` floor, `128 MiB` `LayerSummary` RAM cap, skips oversized `L`/`K`/`x` metadata & non-manifest binaries, root `manifest.json`/`index.json` budget isolation. |
| **HTTPS Advisory Feeds** | Body caps: `2 MiB` Vulnrichment CVE 5.1, `4 MiB` EPSS, `16 MiB` OSV/KEV/Vulnrichment index & compressed feed. Allowlists: `normalize_valid_cve`, OSV `v.id` (`1..=128` `[A-Za-z0-9._-]`). Hydration/index caps: `10_000` vuln IDs / `128 MiB` OSV, `500` CVEs / `32 MiB` / `500_000` entries / `MAX_VULNRICHMENT_JSON_DEPTH = 32` / `100:1` gzip ratio after `256 KiB` floor (`.json.gz` + `Content-Encoding: gzip`). |
| **LSP (`uirapia lsp`)** | `MAX_OPEN_DOCS = 512`, `64 MiB` cumulative open buffers, `1,024` `contentChanges` per event, conflicting `Content-Length` rejection, `%00`/raw-NUL URI rejection, `matching_root` + `ensure_no_symlink_between` on `didOpen`/`didChange`/`didSave`. |
| **MCP (`uirapia mcp`)** | `MAX_MCP_LINE_BYTES = 4 MiB` (`-32600` error frame + exit `2`; `-32700` invalid UTF-8 recovery), `DEFAULT_MAX_FINDINGS = 200`, `MAX_FINDINGS_PAGE_LIMIT = 1_000`, `MAX_PLUGIN_ARGS = 64` (`4 KiB` each), `MAX_MCP_RESPONSE_BYTES = 2 MiB`. |
| **Plugin `stdio`** | `MAX_PLUGIN_STDOUT_BYTES = 32 MiB`, `MAX_PLUGIN_STDERR_BYTES = 64 KiB`, configurable timeout kill/wait. |

## 4. Network, Agentic & Subprocess Hardening

- **Output Neutralization:**
  - Strips control/ANSI escapes and BiDi overrides in terminal snippets, custom YAML rule metadata, `PURL` percent-encoding, `SBOM`/`OpenVEX` descriptions, and external plugin outputs (including `Finding::attack_chains` `attack_chain_id`, `pattern_id`, and `related_fingerprints`, scrubbed for secrets both before and after snippet sanitization).
  - `sanitize_aibom_endpoint_url` also redacts IPv4-mapped IPv6 private/link-local/CGNAT/unspecified hosts (`::ffff:0:0/96`), and `scrub_sbom_report` runs unconditionally across workspace and container SBOM fields (`purl`, `version`, `manifest_paths`, `model_card`, `vulnerabilities[]`, `dependencies[]`, `services[]`, `tool_components[]`, `image_name`).
  - MCP applies non-truncating `sanitize_metadata_field` + XML escaping across all `Finding`, `RuleMetadata`, and `uirapia_sbom` fields (paired with a `SECURITY BOUNDARY` note on `uirapia_sbom`) and fences snippets inside `<untrusted_code_snippet>`.
- **Advisory Sync URL, Redirect & Privacy Policy:** Transmits only public `(ecosystem, name, version)` tuples to `OSV.dev` (skipping `Cargo.lock` workspace/path members, `git+...` dependencies, and private-registry crates outside `crates.io` Git/sparse indexes, while still retaining them in local SBOMs and offline scans, and reporting the skipped count on `stderr`). Validates `--api-url` / `--epss-url` / `--kev-url` / `--vulnrichment-url` with `ureq::http::Uri` (`https://` or exact `localhost`/`127.0.0.1`/`[::1]`, no userinfo/fragments/control chars), enforces `.https_only(true)` + `.max_redirects(0)` with explicit 3xx rejection, skips default public `EPSS`/`KEV`/`Vulnrichment` feeds on loopback HTTP `--api-url` (reporting skipped sources explicitly and omitting unqueried `epss`/`kev` fields rather than emitting synthetic `0.0`/`false`), validates OSV `v.id` against `[A-Za-z0-9._-]`, and verifies CVE 5.1 `dataType == "CVE_RECORD"`, `cveMetadata.cveId`, `content.id`, SSVC enums, and `#[serde(deny_unknown_fields)]` on compact SSVC payloads.
- **MCP Tool Isolation:**
  - Confines `uirapia_scan` (`rules_dir`, `vex_paths`), `uirapia_list_rules` / `uirapia_explain_rule` (`rules_dir`), `uirapia_image_scan`, `uirapia_sbom`, `uirapia_advisories_status`, and `uirapia_triage_vex` inside the canonical workspace root via `ensure_no_symlink_between` with zero outbound network calls.
  - Enforces strict `additionalProperties: false` JSON Schemas (`-32602` validation errors, MCP tool `annotations`) and fail-closed `.uirapia-baseline.json` loading inside `uirapia_run_plugin`.
  - Restricts `uirapia_triage_vex` writes to non-symlinked `.json` files outside `.git`/`target`/`node_modules`, validating 64-hex fingerprints, canonical OpenVEX statuses/justifications, scrubbing secrets (`scrub_secrets` before and `scrub_secrets_in_place` after `sanitize_snippet`) from `justification` before persistence, mandatory `vex_justification` on `not_affected` suppressions, verifiable remediation evidence (commit SHA, PR/issue ID, advisory ID, or patched version) on `fixed` suppressions (protecting the SSVC `Act` guard), fail-closed `uirapia.toml` loading, and existing-file schemas.
  - Validates `[context]` strictly via `#[serde(deny_unknown_fields)]` (`internet_exposed = false`, `mission_impact = "medium"`) and retains a `Track*` (`60 days`) floor on `CISA KEV` / `Active` findings.
- **Zero-Trust Subprocess Plugins:** Loads `uirapia plugin` executables solely from `~/.uirapia/plugins` after symlink rejection and mandatory `SHA-256` verification against `plugins.toml` (never exposing `trust`/`remove` to MCP).
- **Hardened Git Invocations:**
  - Both `git log` (`uirapia-secrets`) and `git diff` / `git ls-files` (`uirapia-core`) pass `--no-pager --literal-pathspecs -c core.quotepath=false -c core.fsmonitor=false -c core.hooksPath= -c core.attributesFile= -c protocol.allow=never -c core.sshCommand=false -c credential.helper= -c diff.external= -c gpg.program=false --no-ext-diff --no-textconv --no-color`.
  - `git log` additionally pins `diff.mnemonicPrefix`/`noprefix`/`submodule`/`suppressBlankEmpty`, `--cc`, `--src-prefix=a/`, and `--dst-prefix=b/`.
  - Env hardening sets `LC_ALL=C`, `LC_MESSAGES=C`, `GIT_NO_LAZY_FETCH=1`, `GIT_TERMINAL_PROMPT=0` (plus `GIT_CONFIG_NOSYSTEM=1` and `GIT_CONFIG_GLOBAL=/dev/null|NUL` for `--diff`), and scrubs inherited `GIT_*` repo/hook/config/transport vars (`GIT_DIR`, `GIT_WORK_TREE`, `GIT_SSH_COMMAND`, `GIT_EXTERNAL_DIFF`, `GIT_ASKPASS`, `GIT_EXEC_PATH`, `GIT_CONFIG_PARAMETERS`, `GIT_CONFIG_COUNT`, `GIT_TEMPLATE_DIR`).
  - Unquotes C-escaped paths, validates refs with `validate_git_ref`, and terminates options with `--` without shell interpolation.
