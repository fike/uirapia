# CLI & Protocol Reference

<!-- SPDX-License-Identifier: Apache-2.0 -->

## Commands

| Command | Purpose |
| :--- | :--- |
| `uirapia scan [PATH]` | Run single-pass offline SAST (`Tree-sitter`), Secrets (SIMD + entropy + `--git-history`), Reachable SCA, and `IaC`/`MCP` checks (`--format text\|json\|sarif\|cyclonedx\|openvex`). |
| `uirapia image <ARCHIVE>` | Stream an OCI / `docker save` container archive (`.tar`, `.tar.gz`, `.tar.zst`) without Docker (`apk`, `dpkg`, lockfiles, multi-layer secrets, `UIRAPIA-IMG-001..003`). |
| `uirapia sbom [PATH\|--image TAR]` | Emit native `CycloneDX 1.6` SBOM (`O(L)` fast path) or `OpenVEX v0.2.0` JSON-LD (`--format cyclonedx\|openvex`, `--with-vex`, `--output <FILE>`). |
| `uirapia advisories sync [PATH\|--image TAR]` | Query `OSV.dev`, `FIRST.org` `EPSS` (`epss` + `epss_percentile`), and `CISA KEV` for lockfiles or OCI archives (`--api-url`, `--epss-url`, `--kev-url`, `--no-enrich`, `--output`) into `.uirapia-advisories.json`. |
| `uirapia advisories status [PATH] [--advisory-db <FILE>] [--format text\|json]` | Inspect offline built-in + cached advisory telemetry (`KEV`/`EPSS`, lockfiles, cache age, `sync_recommended`) without network calls; exits `2` on corrupt cache JSON. |
| `uirapia plugin <list\|trust\|verify\|remove\|run>` | Manage and execute `SHA-256`-verified external subprocess plugins (`uirapia-<name>`) isolated from scanned repositories (`ADR 0009`). |
| `uirapia rules [--format text\|json] [--rules <PATH>]` | List all 52 built-in rules plus any workspace or `--rules` declarative YAML custom rules. |
| `uirapia merge <SARIF...>` | Deduplicate and consolidate multiple OASIS SARIF 2.1.0 reports into one run. |
| `uirapia mcp` | Start the JSON-RPC 2.0 Model Context Protocol (`2024-11-05`) server over `stdio` (9 tools including `uirapia_triage_vex` and `uirapia_advisories_status`). |
| `uirapia lsp` | Start the JSON-RPC 2.0 Language Server Protocol (`Content-Length` stdio) server. |
| `uirapia init [PATH] [--agents]` | Generate `uirapia.toml` and (with `--agents`) install the 4 Apache-2.0 AppSec skills. |

## Exit Codes

- `0`: Clean scan (or all findings below `--fail-on` threshold) / successful command.
- `1`: One or more active security findings met or exceeded `--fail-on` (default `high`).
- `2`: Usage, CLI flag, or configuration/input validation error (`uirapia.toml`, `--baseline`, `--diff`).
- `3`: Unexpected internal engine or I/O error.

## Scan Flags

- `--format <text|json|sarif|cyclonedx|openvex>` (or `-f`): Select output format (default `text`).
- `--fail-on <info|low|medium|high|critical>`: Minimum finding severity triggering exit code `1` (default `high`).
- `--diff <GIT_REF>`: Restrict working-tree scan to files changed relative to `<GIT_REF>`; when paired with `--git-history`, limits history traversal to `<GIT_REF>..HEAD`.
- `--git-history`: Stream `git log -p -U0` in bounded `64 KiB` / `256 KiB` buffers to detect secrets committed in past revisions (including deleted files).
- `--max-commits <N>`: Maximum commits inspected by `--git-history` (default `500`; `0` inspects full commit history).
- `--baseline <FILE>`: Suppress findings via `.uirapia-baseline.json` or an `OpenVEX v0.2.0` JSON-LD document.
- `--advisory-db <FILE>`: Load a custom offline OSV advisory JSON database.
- `--rules <PATH>`: Load declarative YAML `Tree-sitter` custom SAST rule manifests from a `.yaml`/`.yml` file or directory (repeatable; runs on the shared single-pass CST alongside `[rules].dirs`).

## Container Image Flags (`uirapia image <ARCHIVE>`)

- `<ARCHIVE>`: Path to `.tar`, `.tar.gz`, or `.tar.zst` OCI / `docker save` archive (streamed zero-disk in memory).
- Supports `--format <text|json|sarif|cyclonedx|openvex>`, `--fail-on <SEVERITY>`, `--baseline <FILE>`, `--advisory-db <FILE>`, and `--output <FILE>`.

## Advisory Sync & Status Flags (`uirapia advisories`)

- `uirapia advisories sync [PATH|--image <ARCHIVE>]`:
  - `--api-url <URL>`: Override the `OSV.dev` batch query endpoint.
  - `--epss-url <URL>`: Override the `FIRST.org` EPSS lookup endpoint (`epss` + `epss_percentile`).
  - `--kev-url <URL>`: Override the `CISA KEV` Known Exploited Vulnerabilities JSON catalog endpoint.
  - `--no-enrich`: Skip `FIRST.org` EPSS and `CISA KEV` enrichment queries (fetch `OSV.dev` advisories only).
  - `--output <FILE>`: Destination cache path (default `.uirapia-advisories.json`).
- `uirapia advisories status [PATH]`:
  - `--advisory-db <FILE>`: Inspect a specific offline advisory cache JSON instead of `.uirapia-advisories.json`.
  - `--format <text|json>`: Output human-readable summary or structured telemetry JSON (100% offline; exits `2` on corrupt cache JSON).

## Zero-Trust Plugin Commands (`uirapia plugin`)

- `uirapia plugin list [--plugin-dir <DIR>] [--format text|json]`: Lists registered plugins and verifies pinned `SHA-256` digests against `~/.uirapia/plugins/plugins.toml`.
- `uirapia plugin trust <BINARY> [--name <NAME>] [--version <VER>] [--description <DESC>] [--plugin-dir <DIR>]`: Copies a plugin binary into the trusted user plugin directory and pins its `SHA-256` digest.
- `uirapia plugin verify [<NAME>] [--plugin-dir <DIR>]`: Exits `0` if every pinned binary matches its `SHA-256` digest without symlink escapes, or `1` otherwise.
- `uirapia plugin remove <NAME> [--plugin-dir <DIR>]`: Removes a trusted plugin entry and executable.
- `uirapia plugin run <NAME> [--format text|json|sarif] [--fail-on <SEV>] [--baseline <FILE>] [--timeout-secs <N>] [-- <ARGS...>]`: Verifies `SHA-256`, executes `uirapia-<NAME>` cleanly via `stdio`, ingests `SARIF 2.1.0` / `Finding` JSON, and scrubs ANSI/BiDi/secret strings.

## Configuration (`uirapia.toml`)

```toml
[scan]
fail_on = "high"
max_file_bytes = 4194304
max_history_commits = 500
exclude = ["testdata/corpus"]

[rules]
dirs = ["rules/custom"]
```

## Declarative YAML Custom SAST Rules (`ADR 0011`)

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

- **Supported `languages`:** `python`, `javascript` (`js`, `jsx`), `typescript` (`ts`, `tsx`), `go`, `rust`, `java`, `php`, `c`, `cpp`, `ruby`.
- **Guardrails:** `[rules].dirs` must remain confined inside the workspace root with no symlink traversal; malformed YAML, unknown keys, anchors/aliases, built-in ID collisions, or invalid `Tree-sitter` S-expressions fail loudly with exit code `2`.

## Stream & Environment Discipline

- Structured outputs (`--format sarif`, `--format json`, and `text` findings) write strictly to `stdout`.
- Scan summaries, progress notes, and error diagnostics write strictly to `stderr`.
- Setting `NO_COLOR=1` or `TERM=dumb` disables all ANSI color sequences.
