# Uirapia AppSec Agent Pack

<!-- SPDX-License-Identifier: Apache-2.0 -->

Distributable **Apache-2.0** skills and a read-only reviewer subagent that equip any AI Code Agent (**Antigravity / Gemini CLI**, **Claude Code**, **Cursor**, **GitHub Copilot**, **OpenAI Codex**, **OpenCode**) with Uirapia's Application Security workflows.

---

## 1. Skills vs. MCP vs. Subagents (AppSec Mental Model)

If your AppSec team is rolling out AI coding agents across repositories, deploy **Skills** and **`uirapia mcp`** together:

| Primitive | Location | What It Does | Security Boundary |
| :--- | :--- | :--- | :--- |
| **Agent Skills (`SKILL.md`)** | `.agents/skills/<name>/SKILL.md` | Procedural playbooks loaded on demand into the LLM prompt that tell the agent *when* and *how* to gate PRs, triage CVEs, remediate findings, or author custom rules. | Pure Markdown guidance; zero executable scripts. |
| **MCP Server (`uirapia mcp`)** | `.mcp.json` / `.vscode/mcp.json` / `opencode.json*` / `claude_desktop_config.json` | Deterministic, **100% offline**, workspace-confined Rust tool server exposing 9 structured JSON tools (`uirapia_scan`, `uirapia_sbom`, `uirapia_image_scan`, `uirapia_triage_vex`, `uirapia_advisories_status`, `uirapia_explain_rule`, `uirapia_list_rules`, `uirapia_list_plugins`, `uirapia_run_plugin`). | Confined to workspace root; strips ANSI/BiDi; scrubs secrets; fences code in `<untrusted_code_snippet>`; never performs outbound network calls (`advisories sync` and `plugin trust` are CLI-only). |
| **Subagent (`uirapia-appsec-reviewer.md`)** | `.agents/subagents/uirapia-appsec-reviewer.md` | Isolated **read-only** AppSec reviewer persona for pull requests and local diffs. | Read-only tool permissions; never mutates code silently. |

---

## 2. Installation & Multi-Agent Discovery

Run `uirapia init --agents` in any target repository to generate `uirapia.toml` and install all **6 Apache-2.0 skills** plus the **read-only reviewer subagent**:

```bash
uirapia init --agents
```

Installed files:
- `uirapia.toml` (created if absent)
- `.agents/skills/<skill-name>/SKILL.md` (all 6 skills below)
- `.agents/subagents/uirapia-appsec-reviewer.md`

### Wiring Into Your Team's AI Coding Agent
- **Antigravity / Gemini CLI / Codex / OpenCode:** Discover `.agents/skills/` automatically; point `.agents/mcp_config.json` or `opencode.json` at `uirapia mcp`.
- **Claude Code:** Symlink `.claude/skills -> ../.agents/skills`, copy `.agents/subagents/uirapia-appsec-reviewer.md` into `.claude/agents/` (it ships with read-only `tools: [Read, Grep, Glob, Bash]` frontmatter that works out of the box), and add `.mcp.json` running `uirapia mcp`.
- **Cursor:** Reference `.agents/skills/` and copy `uirapia-appsec-reviewer.md` into `.cursor/agents/`, with `.cursor/mcp.json` running `uirapia mcp`.
- **VS Code / GitHub Copilot:** Copy `uirapia-appsec-reviewer.md` into `.github/agents/uirapia-appsec-reviewer.agent.md` with `tools: ["read", "search", "shell"]` for GitHub Copilot's tool schema, and add `.vscode/mcp.json` running `uirapia mcp`.

For complete copy-paste MCP configs, OpenCode v2.0 setup, LSP setup, and GitHub Actions SARIF pipelines, see [`docs/how-to/ai-agents-and-ci.md`](../../docs/how-to/ai-agents-and-ci.md).

---

## 3. Included Skills (`skills/*/SKILL.md`)

1. **`uirapia-scan-guard`:** Pre-commit / pre-PR incremental security gate (`uirapia_scan` MCP tool or `uirapia scan . --diff <GIT_REF> --git-history=auto`), `--fail-on-ssvc` urgency gating, `--vex` multi-source overlays, `attack_chains` review, `--require-fresh-advisories` cache gating, and baseline/OpenVEX awareness.
2. **`uirapia-smart-triage`:** Risk-based triage combining deterministic `SSVC v2.1` + `CISA BOD 26-04` SLAs (`[context]`), `attack_chains`, Workspace Import Reachability, `FIRST.org` EPSS (`epss` + `epss_percentile`), `CISA KEV`, and `CISA Vulnrichment`, with audited `uirapia_triage_vex` persistence (`.uirapia-baseline.json` or `OpenVEX v0.2.0`).
3. **`uirapia-safe-remediate`:** Structural remediation loop grounded in `uirapia_explain_rule` (including `UIRAPIA-CHAIN-001..005` attack-chain patterns) across SAST, Secrets (`--git-history` rotation check), SCA (`pnpm`/`yarn`/`bun.lock` lockfiles), Cloud IaC, and Sumex pipelines (`UIRAPIA-SUMEX-001..004`), verified by re-scanning and running tests.
4. **`uirapia-audit-agentic-config`:** Audits `mcp.json`, `*.mcp.jsonc`, `opencode.json*`, `claude_desktop_config.json`, `SKILL.md`/`AGENTS.md` (tool poisoning & Trojan-Source BiDi `UIRAPIA-MCP-001..003`), GitHub Actions, Dockerfiles, Kubernetes/Helm, Terraform/OpenTofu, and `.sumex/pipeline.ts` (`UIRAPIA-SUMEX-001..004`) configs.
5. **`uirapia-supply-chain-sbom`:** Emits `CycloneDX 1.6` SBOM/**AIBOM** + `OmniBOR` (`gitoid:blob:sha256`) documents (`uirapia_sbom`), exports/applies multi-source `OASIS CSAF 2.0` (`--vex`, `--ignore-vendor-vex`) and `OpenVEX v0.2.0`, inspects zero-Docker OCI container archives (`uirapia_image_scan` / `uirapia image`, `UIRAPIA-IMG-001..003` + `attack_chains`), and verifies K8s/Terraform supply-chain posture.
6. **`uirapia-custom-rule-author`:** Authors and validates organization declarative YAML `Tree-sitter` custom SAST rules (`ORG-*`, `--rules`, `[rules].dirs`, `ADR 0011`) without requiring Uirapia's Rust workspace.

## 4. Included Subagent (`subagents/`)

- **`uirapia-appsec-reviewer.md`:** Read-only AppSec code-review persona for pull requests, diffs, container archives, `SSVC v2.1` / `BOD 26-04` triage, multi-source `CSAF 2.0` VEX overlays, `attack_chains`, IaC manifests, and agentic configs.
