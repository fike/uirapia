---
name: sync-agent-harness
description: "Synchronizes and validates multi-agent files (CLAUDE.md, .claude/, .cursor/, .github/, .vscode/, .agents/skills.json, MCP configs, and CLI embedded agent-pack assets) from canonical .agents/ and integrations/agent-pack/ sources. Use after editing rules, skills, or subagents."
license: Apache-2.0
---

# Synchronize Multi-Agent Harness

## Steps

1. Make all edits exclusively in the canonical sources:
   - `AGENTS.md`, `crates/AGENTS.md`, `rules/AGENTS.md` (each must stay `< 24,000` bytes)
   - `.agents/subagents/*.md`
   - `.agents/skills/*/SKILL.md`
   - `integrations/agent-pack/skills/*/SKILL.md` and `integrations/agent-pack/subagents/uirapia-appsec-reviewer.md`
2. Run the generator (projects agent adapters, `.mcp.json` / `.agents/mcp_config.json` / `.cursor/mcp.json` / `.vscode/mcp.json`, and `crates/uirapia-cli/assets/agent-pack/` embedded CLI assets):
   ```bash
   cargo xtask sync-agents
   ```
3. Verify zero drift and full compliance:
   ```bash
   cargo xtask sync-agents --check
   ```
4. Commit both the canonical `.agents/` / `integrations/agent-pack/` files and the synchronized adapter/CLI asset files together so every AI Code Agent and `uirapia init --agents` works out-of-the-box.
