# How-To: Integrating AI Code Agents (`MCP`, `Skills`), Editors (`LSP`), and CI/CD

<!-- SPDX-License-Identifier: Apache-2.0 -->

This guide shows AppSec and platform engineers how to wire **Uirapia** across the full developer and agentic SDLC loop:

| Stage | Uirapia Interface | Network Mode | Purpose |
| :--- | :--- | :--- | :--- |
| **IDE Keystroke** | `uirapia lsp` | 100% offline | Sub-second inline diagnostics in VS Code, Neovim, Helix, or Zed. |
| **AI Agent Edit & Review** | `.agents/skills/` + `uirapia mcp` | 100% offline | Skills teach the agent *when/how* to gate and triage; MCP exposes 9 confined, shell-free JSON tools with `<untrusted_code_snippet>` prompt-injection fencing. |
| **PR / Merge Gate** | CI (`advisories sync` + `scan --format sarif`) | Explicit HTTPS sync in CI | Fresh `OSV.dev` + `EPSS` + `CISA KEV` enrichment and GitHub Code Scanning `SARIF 2.1.0` upload. |

> **New to `MCP`, `SKILL.md`, or `<untrusted_code_snippet>` fencing?** Read [Agentic AppSec 101](../explanation/appsec-concepts-and-glossary.md#1-agentic-appsec-101-ai-code-agents-as-a-new-attack-surface--consumer) first.

---

## 1. Install the Apache-2.0 AppSec Skills Pack (`uirapia init --agents`)

AI coding assistants (Antigravity / Gemini CLI, Claude Code, Cursor, GitHub Copilot, Codex, OpenCode) automatically load `SKILL.md` playbooks from `.agents/skills/`. Run `uirapia init --agents` inside any target repository to install Uirapia's Apache-2.0 AppSec skills pack (see [`integrations/agent-pack/`](https://github.com/fike/uirapia/tree/main/integrations/agent-pack) for the full pack documentation and read-only reviewer subagent):

```bash
uirapia init --agents
```

Core workflows installed into `.agents/skills/` and `.agents/subagents/`:
- **`uirapia-scan-guard`:** Runs `uirapia_scan` (or `uirapia scan . --diff <GIT_REF> --git-history`) before commits/PRs and blocks newly introduced high/critical vulnerabilities.
- **`uirapia-smart-triage`:** Prioritizes findings using Workspace Import Reachability (`reachable: true`), `FIRST.org EPSS` (`epss` + `epss_percentile`), and `CISA KEV`, and records audited suppressions via `uirapia_triage_vex`.
- **`uirapia-safe-remediate`:** Guides structural fixes grounded in `uirapia_explain_rule` (parameterized queries, multi-arg process execution, SemVer lockfile upgrades, IaC hardening) verified by re-running `uirapia_scan`.
- **`uirapia-audit-agentic-config`:** Audits `.mcp.json`, `.vscode/mcp.json`, `SKILL.md`, `AGENTS.md`, GitHub Actions, Dockerfiles, Kubernetes/Helm, and Terraform/OpenTofu configs (`UIRAPIA-MCP-001..003`, `GHA-*`, `DOCKER-*`, `K8S-*`, `TF-*`).
- **`uirapia-supply-chain-sbom`:** Emits `CycloneDX 1.6` SBOMs (`uirapia_sbom`), exports/applies `OpenVEX v0.2.0`, and inspects zero-Docker OCI container archives (`uirapia_image_scan` / `uirapia image`, `UIRAPIA-IMG-001..003`).
- **`uirapia-custom-rule-author`:** Authors and validates organization declarative YAML `Tree-sitter` custom SAST rule packs (`ORG-*`, `--rules`, `[rules].dirs`).
- **`.agents/subagents/uirapia-appsec-reviewer.md`:** Read-only AppSec code-review subagent persona for pull requests and local diffs.

---

## 2. Configure the Model Context Protocol (`MCP`) Server

`uirapia mcp` speaks JSON-RPC 2.0 (`2024-11-05`) over `stdio`. It is **100% offline by design** (`ADR 0010`), confines every read/write strictly inside the canonical workspace root (blocking symlinks and traversal), strips ANSI/BiDi escapes, scrubs secrets, and wraps repository snippets inside `<untrusted_code_snippet>` boundary tags so hostile code comments cannot hijack the calling LLM.

### Exposed MCP Tools (`9` Tools)

Full JSON input schemas live in [CLI & Protocol Reference](../reference/cli.md#mcp-protocol-tools-uirapia-mcp). Summary:
- `uirapia_scan`: Scans a workspace-relative `path` (default `"."`) with optional `diff`, `git_history`, `max_commits`, and confined `rules_dir` parameters.
- `uirapia_image_scan`: Streams a workspace-confined OCI / `docker save` archive (`.tar`, `.tar.gz`, `.tar.zst`) without Docker and returns fenced OS/app SCA, multi-layer secret, and `UIRAPIA-IMG-001..003` findings.
- `uirapia_sbom`: Emits a `CycloneDX 1.6` SBOM or `OpenVEX v0.2.0` triage document for a confined `path` (`format: "cyclonedx" | "openvex"`, `with_vex: bool`).
- `uirapia_advisories_status`: Inspects offline SCA advisory coverage, `CISA KEV` / `EPSS` counts, workspace lockfiles, and `.uirapia-advisories.json` freshness (`sync_recommended`, `cache_valid`) for `path` / optional `advisory_db` with zero network calls.
- `uirapia_triage_vex`: Records or updates an audited `.uirapia-baseline.json` or `OpenVEX v0.2.0` statement bound to a **64-hex `fingerprint`** (obtained from `uirapia_scan` or `uirapia scan . --format json`), with `rule_id`, `status`, optional `vex_justification`, `justification` (`>= 8` chars), optional `purl`, `format`, and `baseline_path`.
- `uirapia_explain_rule`: Explains a `rule_id` (built-in or workspace custom rule, e.g., `UIRAPIA-PY-001`) with `CWE`, `OWASP` mapping, and remediation guidance.
- `uirapia_list_rules`: Returns all active built-in rules **plus** workspace `[rules].dirs` declarative YAML custom rules.
- `uirapia_list_plugins`: Lists `SHA-256`-pinned external plugins from the operator's trusted `~/.uirapia/plugins/plugins.toml` registry (see [Custom Rules & Plugins](./custom-rules-and-plugins.md)).
- `uirapia_run_plugin`: Executes an already verified external plugin (`name`, optional `args`, `120s` default timeout) and returns sanitized/fenced findings (`trust`/`remove` are intentionally CLI-only).

### Security Guardrails for Enterprise Team Rollouts
- **Pin the local binary, never `npx -y ...@latest`:** Point `.mcp.json` / `.vscode/mcp.json` at the local verified `uirapia` binary (`"command": "uirapia", "args": ["mcp"]`) so your own config never violates `UIRAPIA-MCP-001`.
- **Keep network sync out-of-band:** Run `uirapia advisories sync .` in CI or an explicit developer shell command—never give an LLM arbitrary network sync privileges.
- **Keep plugin trust CLI-only:** Operators pin plugin `SHA-256` hashes once via `uirapia plugin trust`; AI agents can only list and execute pre-verified plugins.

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

---

## 3. Configure Real-Time Editor Diagnostics (`LSP`)

`uirapia lsp` implements the Language Server Protocol over `Content-Length` framed `stdio` with accurate UTF-16 code-unit columns (`textDocument/didOpen`, `textDocument/didChange`, `textDocument/didClose`; `textDocument/didSave` handling is tracked in [#67](https://github.com/fike/uirapia/issues/67)).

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

---

## 4. GitHub Actions SARIF Code Scanning Pipeline

Always pin third-party GitHub Actions to full 40-character commit SHAs (`UIRAPIA-GHA-001`) and verify the downloaded `uirapia` release tarball against `SHA256SUMS.txt` before executing it:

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
    env:
      UIRAPIA_VERSION: v0.2.0
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1

      - name: Install verified Uirapia binary
        run: |
          ARCHIVE="uirapia-${UIRAPIA_VERSION}-x86_64-unknown-linux-gnu.tar.gz"
          BASE="https://github.com/fike/uirapia/releases/download/${UIRAPIA_VERSION}"
          curl -fsSLO "${BASE}/${ARCHIVE}"
          curl -fsSLO "${BASE}/SHA256SUMS.txt"
          sha256sum --check --ignore-missing SHA256SUMS.txt
          tar -xzf "${ARCHIVE}"
          sudo install -m 755 "uirapia-${UIRAPIA_VERSION}-x86_64-unknown-linux-gnu/uirapia" /usr/local/bin/uirapia
          rm -rf "${ARCHIVE}" SHA256SUMS.txt "uirapia-${UIRAPIA_VERSION}-x86_64-unknown-linux-gnu"

      - name: Sync live OSV, EPSS & CISA KEV advisories
        run: uirapia advisories sync .

      - name: Run Uirapia SARIF scan
        run: uirapia scan . --format sarif --fail-on high > uirapia.sarif

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934 # v4.39.5
        with:
          sarif_file: uirapia.sarif
```

To enforce org-specific custom YAML SAST rules or external `SHA-256`-pinned plugins alongside this pipeline, see [How-To: Custom YAML SAST Rules & Zero-Trust Plugins](./custom-rules-and-plugins.md).
