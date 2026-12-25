<!-- SPDX-License-Identifier: Apache-2.0 -->

# uirapia

Single-binary, zero-Docker Application Security (`AppSec`) CLI combining Tree-sitter SAST, SIMD + entropy secret scanning (including `--git-history`), reachable SCA (16 lockfile formats), zero-Docker OCI container inspection, IaC/AI-agent auditing, `SARIF 2.1.0`, `CycloneDX 1.6` SBOM, `OpenVEX v0.2.0`, `MCP`, and `LSP`.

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
