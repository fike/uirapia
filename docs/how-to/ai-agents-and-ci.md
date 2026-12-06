# How-To: Integrating AI Code Agents (`MCP`, `Skills`), Editors (`LSP`), and CI/CD

<!-- SPDX-License-Identifier: Apache-2.0 -->

## 1. Install the Apache-2.0 AppSec Skills Pack

Run `uirapia init --agents` in any repository to install four `agentskills.io`-compliant skills into `.agents/skills/`:
- `uirapia-scan-guard`: Runs `uirapia scan --diff HEAD` before commits/PRs and blocks newly introduced high/critical vulnerabilities.
- `uirapia-smart-triage`: Prioritizes findings using AST context, `reachable: true` SCA status, `EPSS`, and `CISA KEV`.
- `uirapia-safe-remediate`: Guides structural fixes (parameterized queries, multi-arg process execution, SemVer lockfile upgrades) verified by re-running `uirapia scan`.
- `uirapia-audit-agentic-config`: Audits `.mcp.json`, `.vscode/mcp.json`, `SKILL.md`, and `AGENTS.md` for unpinned servers, leaked tokens, and indirect prompt injection.

## 2. Configure the Model Context Protocol (`MCP`) Server

`uirapia mcp` speaks JSON-RPC 2.0 (`2024-11-05`) over `stdio`, confining all file access strictly within the workspace root and wrapping untrusted code snippets in explicit boundary delimiters.

Add `.mcp.json` (Claude Code / Cursor / Antigravity) or `.vscode/mcp.json` (VS Code / GitHub Copilot):

```json
{
  "mcpServers": {
    "uirapia": {
      "command": "uirapia",
      "args": ["mcp"]
    }
  }
}
```

Exposed MCP tools:
- `uirapia_scan`: Scans a workspace-relative path (with optional `diff_ref`) and returns structured findings.
- `uirapia_rules`: Returns the full catalog of built-in rules, severities, and `CWE` mappings.

## 3. Configure Real-Time Editor Diagnostics (`LSP`)

`uirapia lsp` implements the Language Server Protocol over `Content-Length` framed `stdio` with accurate UTF-16 code-unit columns (`textDocument/didOpen`, `didChange`, `didSave`).

Example Neovim (`vim.lsp.start`) setup:

```lua
vim.api.nvim_create_autocmd({ "FileType" }, {
  pattern = { "rust", "python", "javascript", "typescript", "typescriptreact", "go", "java", "php", "c", "cpp", "ruby", "dockerfile", "yaml", "json" },
  callback = function()
    vim.lsp.start({
      name = "uirapia",
      cmd = { "uirapia", "lsp" },
      root_dir = vim.fs.root(0, { "uirapia.toml", ".git" }),
    })
  end,
})
```

## 4. GitHub Actions SARIF Code Scanning Pipeline

Always pin third-party GitHub Actions to full 40-character commit SHAs (`UIRAPIA-GHA-001`):

```yaml
name: Uirapia Security Scan
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  appsec:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - name: Sync live OSV advisories for workspace lockfiles
        run: uirapia advisories sync .
      - name: Run Uirapia SARIF scan
        run: uirapia scan . --format sarif > uirapia.sarif
      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@45775bd8235c68ba998cffa5171334d58593da47
        with:
          sarif_file: uirapia.sarif
```
