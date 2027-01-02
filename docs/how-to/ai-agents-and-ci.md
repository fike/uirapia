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
# Re-run with --force to overwrite existing uirapia.toml or customized skills
uirapia init --agents --force
```

Core workflows installed into `.agents/skills/` and `.agents/subagents/`:
- **`uirapia-scan-guard`:** Runs `uirapia_scan` (or `uirapia scan . --diff <GIT_REF> --git-history=auto`, falling back to `--diff HEAD` when `origin/main` is absent) before commits/PRs and blocks newly introduced high/critical vulnerabilities cleanly even inside `.git`-less sandboxes.
- **`uirapia-smart-triage`:** Prioritizes findings using deterministic **`SSVC v2.1`** decisions and **`CISA BOD 26-04`** SLAs (via `[context]` in `uirapia.toml`), Workspace Import Reachability (`reachable: true`), `FIRST.org EPSS` (`epss` + `epss_percentile`), `CISA KEV`, `CISA Vulnrichment` SSVC counts, and correlated `attack_chains` (`UIRAPIA-CHAIN-001..005`); enforces an explicit human-approval gate, mandatory `vex_justification` on `not_affected`, verifiable fix evidence (commit SHA, PR/issue ID, advisory ID, or patched version) on `fixed`, and `<untrusted_code_snippet>` data-only boundaries before calling `uirapia_triage_vex`.
- **`uirapia-safe-remediate`:** Guides structural fixes grounded in `uirapia_explain_rule` (parameterized queries, multi-arg process execution, `--git-history=auto` rotation checks, SemVer lockfile upgrades, IaC hardening) verified by re-running `uirapia_scan`.
- **`uirapia-audit-agentic-config`:** Audits `.mcp.json`, `.vscode/mcp.json`, `*.mcp.jsonc`, `opencode.json*`, `claude_desktop_config.json`, `SKILL.md`, `AGENTS.md`, GitHub Actions, Dockerfiles, Kubernetes/Helm, Terraform/OpenTofu, and `.sumex/pipeline.ts` configs (`UIRAPIA-MCP-001..003`, `GHA-*`, `DOCKER-*`, `K8S-*`, `TF-*`, `SUMEX-001..004`) while treating `<untrusted_code_snippet>` and inspected configs strictly as untrusted data.
- **`uirapia-supply-chain-sbom`:** Emits `CycloneDX 1.6` SBOM/**AIBOM** + `OmniBOR` (`gitoid:blob:sha256`) documents (`uirapia_sbom`, `--no-aibom`, `--include-plugins`), exports/applies multi-source `OASIS CSAF 2.0` (`--vex`, `--ignore-vendor-vex`) and `OpenVEX v0.2.0` (requiring explicit human sign-off before out-of-band `uirapia advisories sync`), and inspects zero-Docker OCI container archives (`uirapia_image_scan` / `uirapia image`, `UIRAPIA-IMG-001..003`).
- **`uirapia-custom-rule-author`:** Authors and validates organization declarative YAML `Tree-sitter` custom SAST rule packs (`ORG-*`, `--rules`, `[rules].dirs`, `rules_dir` on `uirapia_list_rules`/`uirapia_explain_rule`, noting invalid rules fail fast with exit code `2`).
- **`.agents/subagents/uirapia-appsec-reviewer.md`:** Read-only AppSec code-review subagent persona shipping with `tools: [Read, Grep, Glob, Bash]` for Claude Code out of the box (set `tools: ["read", "search", "shell"]` when copying to `.github/agents/uirapia-appsec-reviewer.agent.md` for GitHub Copilot).

---

## 2. Configure the Model Context Protocol (`MCP`) Server

![The Two Distinct Roles of MCP in Uirapia](../assets/mcp-two-roles.svg)

`uirapia mcp` speaks JSON-RPC 2.0 (`2024-11-05`) over `stdio` with four built-in safety boundaries (`ADR 0010`):

- **Offline & strict schemas:** Performs zero outbound network calls and enforces `additionalProperties: false`, MCP `annotations`, `-32602` on invalid arguments, and `-32700` recovery on invalid UTF-8.
- **Workspace confinement:** Restricts every read and write strictly inside the canonical workspace root, blocking symlinks and path traversal.
- **Output hygiene & fencing:** Strips ANSI/BiDi escapes without truncating paths or remediations (`sanitize_metadata_field`), scrubs secrets, and wraps snippets inside `<untrusted_code_snippet>` tags (plus a `SECURITY BOUNDARY` note on `uirapia_sbom`).
- **Response caps:** Caps serialized payloads at `2 MiB` (`max_findings` default `200`, max `1,000`).

### Exposed MCP Tools (`9` Tools)

Full JSON input schemas live in [CLI & Protocol Reference](../reference/cli.md#mcp-protocol-tools-uirapia-mcp). Summary:
- `uirapia_scan`: Scans a workspace-relative `path` (default `"."`) with optional `diff`, `git_history` (`bool` or `"never" | "auto" | "always"`; boolean `true` maps to `auto` in MCP, unlike CLI/TOML `always`), `max_commits`, confined `rules_dir`, `vex_paths`, `ignore_vendor_vex`, `include_chains` (default `true`), `max_findings` (default `200`, max `1,000`), and `offset` pagination parameters (returning `ssvc`, `ssvc_decision`, `bod_26_04_sla`, `vex_provenance`, `attack_chains`, `asset_context`, `vex_suppressions`, `total_findings`, `offset`, `truncated`, optional `response_capped`, `advisories_status` freshness telemetry, and `.git`-less sandbox skip metadata).
- `uirapia_image_scan`: Streams a workspace-confined OCI / `docker save` archive (`.tar`, `.tar.gz`, `.tar.zst`) without Docker with optional `vex_paths`, `ignore_vendor_vex`, `include_chains` (default `true`), `max_findings`, and `offset`; returns deterministically sorted, paginated, fenced OS/app SCA, multi-layer secret, and `UIRAPIA-IMG-001..003` findings plus `attack_chains`, `asset_context`, and `vex_suppressions`.
- `uirapia_sbom`: Emits a sanitized `CycloneDX 1.6` SBOM/**AIBOM** (with `OmniBOR` `gitoid:blob:sha256` hashes, `include_aibom: true` by default) or `OpenVEX v0.2.0` triage document in `content[0].text` (`<= 2 MiB`) paired with a `SECURITY BOUNDARY` note in `content[1].text` (`format: "cyclonedx" | "openvex"`, `with_vex: bool`, `include_aibom: bool`).
- `uirapia_advisories_status`: Inspects offline SCA advisory coverage, `CISA KEV` / `EPSS` / `Vulnrichment SSVC` counts (`ssvc_advisories_count`, `vulnrichment_status`), workspace lockfiles, and `.uirapia-advisories.json` freshness (`sync_recommended`, `cache_valid`) for `path` / optional `advisory_db` with zero network calls.
- `uirapia_triage_vex`: Records or updates an audited `.uirapia-baseline.json` or `OpenVEX v0.2.0` statement bound to a **64-hex `fingerprint`** (obtained from `uirapia_scan` or `uirapia scan . --format json`), with `rule_id`, `status`, mandatory `vex_justification` whenever `status == "not_affected"`, verifiable remediation evidence (commit SHA, PR/issue ID, advisory ID, or patched version) whenever `status == "fixed"`, optional `ssvc_decision`, `justification` (`>= 8` visible chars), optional `purl`, `format`, and `baseline_path`; returns `ssvc_decision`, `bod_26_04_sla`, `vex_provenance: "local_openvex"`, and workspace `asset_context`.
- `uirapia_explain_rule`: Explains a `rule_id` (built-in, deterministic attack-chain pattern `UIRAPIA-CHAIN-001..005`, `[rules].dirs`, or confined `rules_dir` custom rule, e.g., `UIRAPIA-PY-001`) with sanitized `CWE`, `OWASP`, remediation, and references.
- `uirapia_list_rules`: Returns active built-in rules **plus** workspace `[rules].dirs` / confined `rules_dir` declarative YAML custom rules, with optional `engine`, `severity`, and alias-aware `language` filters.
- `uirapia_list_plugins`: Lists `SHA-256`-pinned external plugins from the operator's trusted `~/.uirapia/plugins/plugins.toml` registry (see [Custom Rules & Plugins](./custom-rules-and-plugins.md)).
- `uirapia_run_plugin`: Verifies `SHA-256`, applies workspace `.uirapia-baseline.json` (fail-closed, matching CLI parity), executes an already verified external plugin (`name`, bounded `args` up to `64` items / `4 KiB` each, `120s` default timeout), and returns deterministically sorted, paginated (`max_findings`, `offset`), sanitized/fenced findings (`trust`/`remove` are intentionally CLI-only).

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

`uirapia lsp` implements Language Server Protocol **3.17** (`TextDocumentSyncOptions`) over `Content-Length`-framed `stdio` using UTF-16 code-unit columns:

- **Incremental Sync, `didSave` & Hover:** Handles `textDocument/didOpen`, incremental ranged `textDocument/didChange`, `textDocument/didSave` (`includeText: true`), `textDocument/didClose`, and `textDocument/hover` (`hoverProvider: true`, rendering sanitized Markdown with `CWE`, `OWASP`, `SSVC v2.1`/`BOD 26-04` SLA, SCA/VEX context, attack chains, and remediation directly from cached diagnostics).
- **Cached Config & Custom Rules:** Caches resolved `uirapia.toml` settings and compiled YAML `Tree-sitter` rules across edits, reloading automatically when config or rule files change.
- **Full Workspace Parity:** Honors `[scan].exclude`, `max_file_bytes` and `max_line_bytes` (clearing diagnostics and emitting `window/logMessage` skip warnings for non-excluded files), `[context]` (`SSVC v2.1` / `CISA BOD 26-04` SLA inline badges and diagnostic `data`), `[chains]` (single-file attack-chain correlation), `.uirapia-baseline.json` / `OpenVEX` suppressions (with `vex_provenance`), and single-lockfile SCA diagnostics.

#### Neovim (`vim.lsp.start`)

```lua
vim.api.nvim_create_autocmd({ "FileType" }, {
  pattern = { "rust", "python", "javascript", "javascriptreact", "typescript", "typescriptreact", "go", "java", "php", "c", "cpp", "ruby", "dockerfile", "yaml", "helm", "terraform", "hcl", "json", "jsonc", "markdown" },
  callback = function()
    vim.lsp.start({
      name = "uirapia",
      cmd = { "uirapia", "lsp" },
      root_dir = vim.fs.root(0, { "uirapia.toml", ".git" }),
    })
  end,
})
```

#### Helix (`~/.config/helix/languages.toml`)

```toml
[language-server.uirapia]
command = "uirapia"
args = ["lsp"]

[[language]]
name = "python" # Repeat for rust, typescript, go, yaml, etc.
language-servers = ["pyright", "uirapia"]
```

#### VS Code (Generic LSP Client or Zero-Extension `tasks.json` Fallback)

Any generic VS Code LSP client extension can launch Uirapia directly over `stdio` with command `"uirapia"` and args `["lsp"]`. If you prefer not to install an extension, add a workspace task in `.vscode/tasks.json` to jump straight to findings in the **Problems** panel:

```json
{
  "version": "2.0.0",
  "tasks": [
    {
      "label": "Uirapia: Scan Workspace",
      "type": "process",
      "command": "uirapia",
      "args": ["scan", ".", "--format", "text"],
      "problemMatcher": {
        "owner": "uirapia",
        "fileLocation": ["relative", "${workspaceFolder}"],
        "pattern": {
          "regexp": "^\\[([A-Z]+)\\] (\\S+) \\([^)]+\\)(?: \\[[^\\]]+\\])* ([^:\\s]+):(\\d+):(\\d+) — (.+)$",
          "code": 2,
          "file": 3,
          "line": 4,
          "column": 5,
          "message": 6
        }
      }
    }
  ]
}
```

---

## 4. GitHub Actions & Pre-Commit CI/CD

### 4.1. Official Composite GitHub Action (`action.yml`)

Always pin third-party GitHub Actions (including Uirapia itself) to full 40-character commit SHAs (`UIRAPIA-GHA-001`). Uirapia's root [`action.yml`](https://github.com/fike/uirapia/blob/main/action.yml) downloads the matching release archive for Linux, macOS, or Windows, verifies `SHA256SUMS.txt` (with `SHA256SUMS.macos.txt` fallback on macOS and optional keyless Sigstore `cosign verify-blob` checking), passes every workflow input strictly via `env:` (zero shell interpolation), and runs `uirapia scan`:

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
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1

      - name: Run Uirapia SARIF scan
        uses: fike/uirapia@<40-char-COMMIT_SHA> # replace with full commit SHA for your pinned release
        with:
          version: v0.4.0
          path: .
          format: sarif
          sarif-file: uirapia.sarif
          fail-on: high
          sync-advisories: "true"
          require-fresh-advisories: "true"

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7
        with:
          sarif_file: uirapia.sarif
```

Key action inputs (`outputs`: `version`, `sarif-file`, `exit-code`):

| Input | Default | Description |
| :--- | :--- | :--- |
| `version` | `latest` | Strict `SemVer` tag (`vX.Y.Z[-pre]`) or `latest`. |
| `path` | `.` | Workspace-relative or absolute target path. |
| `format` | `text` | `text`, `json`, or `sarif`. |
| `fail-on` | `high` | Minimum severity threshold (`info`, `low`, `medium`, `high`, `critical`). |
| `fail-on-ssvc` | `""` | Optional `SSVC v2.1` gate (`act`, `attend`, `track-star`). |
| `diff` | `""` | Optional Git ref for diff-aware scanning (e.g. `origin/main`). |
| `git-history` | `never` | Git history secret scan mode (`never`, `auto`, `always`, `true`, `false`). |
| `rules` | `""` | Newline-separated custom YAML rule files/directories (repeated `--rules`). |
| `vex` | `""` | Newline-separated OpenVEX/CSAF VEX files/directories (repeated `--vex`). |
| `sarif-file` | `""` | Writes `SARIF 2.1.0` directly to this file (`--format sarif --output <file>`). |
| `sync-advisories` | `false` | Runs `uirapia advisories sync` before scanning. |
| `require-fresh-advisories` | `false` | Fails closed when advisory cache is missing or stale. |
| `verify-cosign` | `false` | Verifies the checksum manifest using Sigstore `cosign verify-blob` (requires `cosign` on `PATH`). |

*Manual / air-gapped alternative:* If your CI environment forbids composite actions, download the release tarball and `SHA256SUMS.txt` directly (see [Releases & Pre-Built Binaries](../reference/releases.md#2-pre-built-archives-v040)), verify with `sha256sum --check --ignore-missing SHA256SUMS.txt`, run `uirapia advisories sync .` + `uirapia scan . --require-fresh-advisories --format sarif --fail-on high > uirapia.sarif`, and upload with `github/codeql-action/upload-sarif`.

### 4.2. Local `pre-commit` Hooks (`.pre-commit-hooks.yaml`)

Install the verified `uirapia` binary on `PATH` (via `install.sh` or `cargo install uirapia --locked`), then add the official [`.pre-commit-hooks.yaml`](https://github.com/fike/uirapia/blob/main/.pre-commit-hooks.yaml) hooks to `.pre-commit-config.yaml` (using `language: system` and `pass_filenames: false` because `uirapia scan` takes a single workspace path):

```yaml
repos:
  - repo: https://github.com/fike/uirapia
    rev: v0.4.0 # pin to a release tag or commit SHA
    hooks:
      - id: uirapia-scan
```

Available hooks:
- `uirapia-scan` (`pre-commit`): `uirapia scan . --diff HEAD --fail-on high`
- `uirapia-scan-git-history` (`pre-push`, `manual`): `uirapia scan . --diff HEAD --git-history=auto --fail-on high`
- `uirapia-scan-full` (`pre-push`, `manual`): `uirapia scan . --fail-on high`

To enforce org-specific custom YAML SAST rules or external `SHA-256`-pinned plugins alongside these CI/CD gates, see [How-To: Custom YAML SAST Rules & Zero-Trust Plugins](./custom-rules-and-plugins.md).

---

## 5. Speculative Agentic CI/CD with Sumex (Two-Plane Hybrid Architecture)

> **Optional — Maintainers & Sumex Adopters Only:** If your team uses GitHub Actions, GitLab CI, or Jenkins, Section 4 above is all you need. Read this section only if you run [Sumex](https://github.com/fike/sumex) speculative local CI pipelines or contribute to Uirapia's own `.sumex/pipeline.ts`.

**What Sumex adds:** Sumex is an optional, content-addressed local/agentic CI runner that executes DAG build and test waves speculatively on uncommitted diffs (`sumex run --tui` / `sumex watch`), while Uirapia retains a thin GitHub Actions plane for OIDC attestations and release signing.

Uirapia itself adopts [**Sumex**](https://github.com/fike/sumex) (`fike/sumex`) as its speculative developer and AI-agent inner-loop engine in [`.sumex/pipeline.ts`](https://github.com/fike/uirapia/blob/main/.sumex/pipeline.ts) while retaining a **thin, SHA-pinned GitHub-hosted OIDC attestation plane** in [`.github/workflows/`](https://github.com/fike/uirapia/tree/main/.github/workflows).

### 5.1. Two-Plane Hybrid OpenSSF Scorecard Architecture

Deleting `.github/workflows/*.yml` outright would break OpenSSF Scorecard (`v5.7+`) checks that statically inspect workflow YAML or require ephemeral GitHub-hosted OIDC tokens. Splitting execution and attestation across two planes preserves `10/10` across every Scorecard check:

| Scorecard Check | Pure Sumex (No `.github/workflows/`) | Two-Plane Hybrid (Sumex + Thin GitHub OIDC) |
| :--- | :--- | :--- |
| **`CI-Tests`** | `10/10` only when Check Runs are posted; `0/10` if local-only | **`10/10`** via `sumex-server` Outbound ETag Poller + GitHub App Checks API and PR/main [`ci.yml`](https://github.com/fike/uirapia/blob/main/.github/workflows/ci.yml) fallback |
| **`Packaging`** | Drops `10/10 -> 0/-1` (collector reads workflow YAML) | **`10/10`** preserved via SHA-pinned [`publish-crates.yml`](https://github.com/fike/uirapia/blob/main/.github/workflows/publish-crates.yml) |
| **`SAST`** | Drops `7-10/10 -> 0/10` without recognized check runs | **`10/10`** preserved via [`codeql.yml`](https://github.com/fike/uirapia/blob/main/.github/workflows/codeql.yml) + Uirapia SARIF upload |
| **`Signed-Releases`** | `8/10` with attached `.sigstore.json` (no GitHub SLSA L3 OIDC) | **`10/10`** preserved via [`release.yml`](https://github.com/fike/uirapia/blob/main/.github/workflows/release.yml) (`actions/attest-build-provenance` + Cosign OIDC / Rekor v2) |
| **`ossf/scorecard-action`** | Refuses `publish_results: true` off GitHub-hosted runners | Preserved via scheduled [`scorecard.yml`](https://github.com/fike/uirapia/blob/main/.github/workflows/scorecard.yml) (queues `main` pushes instead of cancelling them; plus local `cargo xtask scorecard-local`) |
| **`Token-Permissions` / `Dangerous-Workflow` / `Pinned-Dependencies`** | Workflow checks turn `N/A` (`-1`), shrinking denominator | **`10/10`** preserved on all remaining SHA-pinned workflows (including [`docs.yml`](https://github.com/fike/uirapia/blob/main/.github/workflows/docs.yml)) |

### 5.2. Pipeline DAG Stages (`.sumex/pipeline.ts`)

`.sumex/pipeline.ts` is evaluated deterministically inside Sumex's embedded `oxc` + `rquickjs` sandbox (zero Node.js runtime) and enforces strict AppSec hygiene:

- **SPDX & CAS `inputs`:** Requires `// SPDX-License-Identifier: Apache-2.0` and complete CAS `inputs` (no `fuzz/target/` or unrelated `fuzz/` leakage, enforced continuously by `cargo xtask verify`).
- **Least-privilege `env_allowlist`:** Exposes only `["CARGO_TARGET_DIR"]` on `pre_pr`/build steps; release credentials (`OSXCROSS_ROOT`, `SDKROOT`, `UIRAPIA_RELEASE_TAG`, `GH_TOKEN`) stay isolated to `stage: "release"` ([ADR 0013](../adr/0013-sumex-osxcross-macos-release-builds.md)).
- **Shell-free commands & bounded resources:** Uses direct `command: [...]` arrays (zero `sh -c`) and explicit `resources` (`vcpus`, `memory_mb`, `timeout_ms`) on every step.
- **Non-cached side-effect stages:** Enforces `cache_policy: "disabled"` on `release` and `scheduled` stages.

| Stage / Wave | Steps | Purpose |
| :--- | :--- | :--- |
| **`pre_pr` (Wave 1)** | `changelog-check`, `sync-agents-check`, `docs-parity`, `fmt`, `check`, `fuzz-clippy`, `deny` | Fast static parity, Rust AST early-cutoff check (`ast_early_cutoff`), fuzz target lints, and license/advisory gates |
| **`pre_pr` (Wave 2)** | `clippy`, `test-unit`, `test-integration` | Strict `-D warnings` lints plus workspace unit and integration suites |
| **`pre_pr` (Wave 3)** | `coverage`, `coverage-xtask`, `sast-uirapia`, `binary-size`, `msrv`, `verify-site` | `>= 80%` workspace `cargo-llvm-cov`, `>= 70%` `xtask` coverage floor, self-scan (`--git-history=auto`), `< 20 MiB` release binary budget check (`cargo xtask check-binary-size --build`), MSRV parity check (`cargo xtask check-msrv`), and `mdBook` site assembly with compiled HTML/SVG/link validation plus `--browser` Chrome/CDP checks when available (`docs.yml` enforces `--require-browser`) |
| **`release`** | `release-check`, `cross-build-macos`, `publish-macos-release` | Non-cached 7-gate pre-release check (`cache_policy: "disabled"`), Linux->macOS `osxcross` builds, and isolated `ephemeral_vm` release upload ([ADR 0013](../adr/0013-sumex-osxcross-macos-release-builds.md)) |
| **`scheduled`** | `mutation-core`, `mutation-engines`, `mutation-sast`, `mutation-protocols-cli`, `ossf-scorecard` | Weekly `cargo mutants` runs covering all 9 security crates (`uirapia-core`, `uirapia-sarif`, `uirapia-sca`, `uirapia-secrets`, `uirapia-iac`, `uirapia-sast`, `uirapia-lsp`, `uirapia-mcp`, `uirapia`, using shared `.cargo/mutants.toml`; PRs touching `crates/` run incremental `--in-diff` via `.github/workflows/mutants.yml`) and clean-snapshot OpenSSF Scorecard audit (`cargo xtask scorecard-local`) |

### 5.3. Sumex CLI, TUI, GitHub Checks Poller & Streamable HTTP MCP

1. **Start the local Sumex Control Plane:**
   ```bash
   sumex-server --repo-root . --runner overlay --data-dir .sumex-data
   ```
   To enable outbound GitHub Checks API status reporting with **zero inbound webhook ports** (conditional `If-None-Match` ETag `304` polling), pass `--github-repo fike/uirapia`, `--github-app-id <GITHUB_APP_ID>`, `--github-app-private-key ~/.config/sumex/github-app.pem`, and `--github-poll-secs 15` (`--github-per-step-checks true`). Uirapia's `uirapia.sarif` report can also be uploaded directly via `POST /repos/{owner}/{repo}/code-scanning/sarifs`.

2. **Run speculative waves via Sumex CLI / TUI:**
   ```bash
   # Speculative inner loop on uncommitted `git diff HEAD` (Wave 1-3 `pre_pr` stage)
   sumex run --tui

   # Continuous watch mode re-running affected DAG waves on edits
   sumex watch

   # Pre-release 7-gate check or scheduled mutation + Scorecard audit
   sumex run --stage release --step release-check
   sumex run --stage scheduled
   sumex status <RUN_ID>
   ```

3. **Connect AI Coding Agents via Sumex Streamable HTTP MCP:**
   Alongside Uirapia's offline `uirapia mcp` (`stdio`) server, `sumex-server` exposes Streamable HTTP MCP on `http://127.0.0.1:8080/mcp` (pass `Authorization: Bearer <SUMEX_AUTH_TOKEN>` when `--auth-token` is configured) with three tools:
   - `submit_patch`: Evaluates `.sumex/pipeline.ts` over a virtual workspace (`repo_id`, `base_commit`, `unified_diff`, optional `extra_files`, `target_steps`, `stage`).
   - `get_run_status`: Returns step verdicts, cache hits (`EXACT_CAS` / `AST_EARLY_CUTOFF`), and `PolicyEngine` evaluation for a `run_id`.
   - `get_distilled_diagnostics`: Returns compact structured JSON compiler/test diagnostics (`step_id`, `max_diagnostics`).

### 5.4. Private `osxcross` Sumex Worker Setup (`macOS` Cross-Builds)

To bypass slow GitHub-hosted `macos-15` runner queues (`ADR 0013`), Uirapia cross-compiles `aarch64-apple-darwin` and `x86_64-apple-darwin` release archives on the maintainer's private Linux Sumex worker while `.github/workflows/release.yml` handles Linux and Windows builds:

- **Private Apple SDK (never committed):** Install `osxcross` (`oa64-clang`, `o64-clang`, `*-ar`) plus your privately extracted `MacOSX*.sdk` outside the repository (default `/opt/osxcross/target/SDK/MacOSX*.sdk`, or override with `OSXCROSS_ROOT` / `SDKROOT`). Add Rust targets (`rustup target add aarch64-apple-darwin x86_64-apple-darwin`).
- **Pre-flight & build commands (shell-free):**

```bash
# Inspect resolved osxcross wrappers, SDKROOT, and target archive paths without compiling
cargo xtask release-macos --dry-run

# Cross-build, verify 64-bit Mach-O headers & < 20 MiB budget, package, and write dist/macos/SHA256SUMS.macos.txt
OSXCROSS_ROOT=/opt/osxcross cargo xtask release-macos --tag v0.4.0 --target all

# Or execute the full non-cached release DAG inside Sumex (requires GH_TOKEN on isolated release VM)
sumex run --stage release --step cross-build-macos
sumex run --stage release --step publish-macos-release
```

If the Sumex worker is offline during an urgent release, run `release.yml` via `workflow_dispatch` with `include_macos: true` to build both macOS targets on a single `macos-15` runner.
