<!-- SPDX-License-Identifier: Apache-2.0 -->

# uirapia

Single-binary, zero-Docker Application Security (`AppSec`) CLI combining Tree-sitter SAST, SIMD + entropy secret scanning (including `--git-history`), reachable SCA (16 lockfile/manifest formats across 9 ecosystems with `CISA Vulnrichment`, `SSVC v2.1`, and `BOD 26-04`), zero-Docker OCI container inspection, IaC/AI-agent auditing, multi-domain attack-chain correlation, `SARIF 2.1.0`, `OASIS CSAF 2.0` (`--vex`), `CycloneDX 1.6` SBOM/**AIBOM** + `OmniBOR`, `OpenVEX v0.2.0`, `MCP`, and `LSP`.

## Installation

```bash
cargo install uirapia --locked
```

Pre-built binaries and installer instructions are documented at <https://fike.github.io/uirapia/docs/reference/releases.html>.

## Quick Start

```bash
# Offline workspace scan
uirapia scan .

# Start the confined MCP server (9 tools) or LSP editor server
uirapia mcp
uirapia lsp
```

## Documentation & License

- Documentation Portal: <https://fike.github.io/uirapia/docs/>
- Website: <https://fike.github.io/uirapia/>
- Repository: <https://github.com/fike/uirapia>
- License: [Apache-2.0](https://github.com/fike/uirapia/blob/main/LICENSE)
