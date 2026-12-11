# How-To: Integrating AI Code Agents (`MCP`, `Skills`), Editors (`LSP`), and CI/CD

<!-- SPDX-License-Identifier: Apache-2.0 -->

## 1. Install the Apache-2.0 AppSec Skills Pack

Run `uirapia init --agents` in any repository to install four `agentskills.io`-compliant skills into `.agents/skills/`:
- `uirapia-scan-guard`: Runs `uirapia scan --diff HEAD` before commits/PRs and blocks newly introduced high/critical vulnerabilities.
- `uirapia-smart-triage`: Prioritizes findings using AST context, `reachable: true` SCA status, `EPSS`, and `CISA KEV`.
- `uirapia-safe-remediate`: Guides structural fixes (parameterized queries, multi-arg process execution, SemVer lockfile upgrades) verified by re-running `uirapia scan`.
- `uirapia-audit-agentic-config`: Audits `.mcp.json`, `.vscode/mcp.json`, `SKILL.md`, and `AGENTS.md` for unpinned servers, leaked tokens, and indirect prompt injection.

## 2. Configure the Model Context Protocol (`MCP`) Server

`uirapia mcp` speaks JSON-RPC 2.0 (`2024-11-05`) over `stdio`, confining all file access strictly within the workspace root and wrapping untrusted code snippets inside `<untrusted_code_snippet>` boundary tags.

Exposed MCP tools:
- `uirapia_scan`: Scans a workspace-relative `path` (defaults to `"."`) with optional `diff` ref, `git_history` (`bool`), `max_commits` (`integer`), and `rules_dir` (workspace-confined custom YAML rules path) parameters, returning structured redacted findings.
- `uirapia_image_scan`: Streams a workspace-confined OCI / `docker save` archive (`.tar`, `.tar.gz`, `.tar.zst`) without Docker and returns OS/app SCA, multi-layer secret, and image config findings fenced inside `<untrusted_code_snippet>` boundaries.
- `uirapia_sbom`: Emits a `CycloneDX 1.6` `SBOM` or `OpenVEX v0.2.0` statement document for a confined `path` (supports `format: "cyclonedx" | "openvex"` and `with_vex: bool`).
- `uirapia_advisories_status`: Inspects offline SCA advisory catalog coverage, `CISA KEV` / `EPSS` counts, workspace lockfiles, and `.uirapia-advisories.json` freshness (`sync_recommended`) without making any network calls.
- `uirapia_triage_vex`: Records or updates an audited `OpenVEX v0.2.0` or `.uirapia-baseline.json` triage statement bound to a 64-hex finding `fingerprint` inside a workspace-confined `.json` file (enforcing symlink, schema-match, and status/justification validation).
- `uirapia_explain_rule`: Explains a `rule_id` (e.g., `UIRAPIA-PY-001`) with `CWE`, `OWASP` mapping, and remediation guidance.
- `uirapia_list_rules`: Returns the full catalog of built-in rules, severities, and `CWE` mappings.
- `uirapia_list_plugins`: Lists `SHA-256`-pinned external plugins from the user's trusted registry (`plugins.toml`).
- `uirapia_run_plugin`: Executes an already verified external plugin (`uirapia-<name>`) and returns sanitized/fenced findings (`trust`/`remove` are intentionally CLI-only).

### 2.1. Claude Code, Cursor & Google Antigravity / Gemini CLI

Create `.mcp.json` (Claude Code), `.cursor/mcp.json` (Cursor), or `.agents/mcp_config.json` (Antigravity) in the project root:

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

### 2.2. VS Code & GitHub Copilot

Create `.vscode/mcp.json`:

```json
{
  "servers": {
    "uirapia": {
      "type": "stdio",
      "command": "uirapia",
      "args": ["mcp"]
    }
  }
}
```

### 2.3. OpenCode (`v2.0+`)

Register Uirapia in your project's `opencode.json` (pass `--global` to register in `~/.config/opencode/`):

```bash
opencode mcp add uirapia -- uirapia mcp
```

OpenCode `v2.0+` invokes MCP servers through its **Code Mode** `execute` tool (`tools.uirapia.uirapia_scan(...)`). If your global `~/.config/opencode/opencode.jsonc` sets `"action": "execute"` to `"deny"`, allow `execute` in your project's `opencode.json`:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "permissions": [
    {
      "action": "execute",
      "resource": "*",
      "effect": "allow"
    }
  ],
  "mcp": {
    "servers": {
      "uirapia": {
        "type": "local",
        "command": ["uirapia", "mcp"]
      }
    }
  }
}
```

**Verify end-to-end with OpenCode CLI:**
- If using the background daemon, reload config with `opencode service restart`; or pass `--standalone` to test in an isolated server instance:

```bash
opencode run --standalone --auto --print-logs --log-level info \
  "Use the uirapia_scan MCP tool on '.' and report any rule_id, line, and CWE."
```

In the `--print-logs` output, confirm `message="mcp connected" server=uirapia tools=9` and the `tools.uirapia.uirapia_scan` invocation.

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
        uses: github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934 # v4.39.5
        with:
          sarif_file: uirapia.sarif
```

## 5. Custom Organization SAST Rules (`--rules` & `[rules].dirs`)

Commit your team's YAML SAST rule pack inside the repository (e.g. `.uirapia/rules/*.yaml`) and enable it in `uirapia.toml`:

```toml
[rules]
dirs = [".uirapia/rules"]
```

Both `uirapia scan` (including `--format sarif`), `uirapia rules`, `uirapia lsp`, and `uirapia mcp` (`uirapia_list_rules`, `uirapia_explain_rule`, and `uirapia_scan` with optional confined `rules_dir`) automatically load and validate those packs on Uirapia's shared single-pass CST. You can also pass ad-hoc packs explicitly via `uirapia scan . --rules ./policy.yaml`.
