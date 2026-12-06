---
name: sync-agent-harness
description: "Synchronizes and validates multi-agent files (CLAUDE.md, .claude/, .cursor/, .github/, .vscode/, .agents/skills.json) from canonical .agents/ sources. Use after editing rules, skills, or subagents."
license: Apache-2.0
---

# Synchronize Multi-Agent Harness

## Steps

1. Make all edits exclusively in the canonical sources:
   - `AGENTS.md`, `crates/AGENTS.md`, `rules/AGENTS.md` (each must stay `< 24,000` bytes)
   - `.agents/subagents/*.md`
   - `.agents/skills/*/SKILL.md`
   - `integrations/agent-pack/skills/*/SKILL.md`
2. Run the generator:
   ```bash
   cargo xtask sync-agents
   ```
3. Verify zero drift and full compliance:
   ```bash
   cargo xtask sync-agents --check
   ```
4. Commit both the canonical `.agents/` files and the synchronized adapter files together so every AI Code Agent works out-of-the-box upon `git clone`.
