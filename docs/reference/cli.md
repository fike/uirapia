# CLI & Protocol Reference (`uirapia` v0.1)

<!-- SPDX-License-Identifier: Apache-2.0 -->

## Commands

| Command | Purpose |
| :--- | :--- |
| `uirapia scan [PATH]` | Run single-pass offline SAST (`Tree-sitter`), Secrets (SIMD + entropy), Reachable SCA, and `IaC`/`MCP` checks (`--format text\|json\|sarif\|cyclonedx\|openvex`). |
| `uirapia sbom [PATH]` | Emit native `CycloneDX 1.6` SBOM (`O(L)` lockfiles-only fast path) or `OpenVEX v0.2.0` JSON-LD (`--format cyclonedx\|openvex`, `--with-vex`, `--output <FILE>`). |
| `uirapia advisories sync [PATH] [--output <FILE>]` | Query `OSV.dev` for workspace lockfiles and export `.uirapia-advisories.json` (auto-loaded offline by `scan` and `sbom`). |
| `uirapia rules [--format text\|json]` | List all 49 built-in rules with engine, severity, and CWE metadata. |
| `uirapia merge <SARIF...>` | Deduplicate and consolidate multiple OASIS SARIF 2.1.0 reports into one run. |
| `uirapia mcp` | Start the JSON-RPC 2.0 Model Context Protocol (`2024-11-05`) server over `stdio`. |
| `uirapia lsp` | Start the JSON-RPC 2.0 Language Server Protocol (`Content-Length` stdio) server. |
| `uirapia init [PATH] [--agents]` | Generate `uirapia.toml` and (with `--agents`) install the 4 Apache-2.0 AppSec skills. |

## Exit Codes

- `0`: Clean scan (or all findings below `--fail-on` threshold) / successful command.
- `1`: One or more active security findings met or exceeded `--fail-on` (default `high`).
- `2`: Usage, CLI flag, or configuration/input validation error (`uirapia.toml`, `--baseline`, `--diff`).
- `3`: Unexpected internal engine or I/O error.

## Configuration (`uirapia.toml`)

```toml
[scan]
fail_on = "high"
max_file_bytes = 4194304
exclude = ["testdata/corpus"]
```

## Stream & Environment Discipline

- Structured outputs (`--format sarif`, `--format json`, and `text` findings) write strictly to `stdout`.
- Scan summaries, progress notes, and error diagnostics write strictly to `stderr`.
- Setting `NO_COLOR=1` or `TERM=dumb` disables all ANSI color sequences.
