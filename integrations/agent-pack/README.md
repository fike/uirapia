# Uirapia AppSec Agent Pack

<!-- SPDX-License-Identifier: Apache-2.0 -->

Distributable **Apache-2.0** skills and subagent templates that equip any AI Code Agent (**Antigravity / Gemini CLI**, **Claude Code**, **Cursor**, **GitHub Copilot**, **OpenAI Codex**, **OpenCode**) with Uirapia's security workflows.

## Included Skills (`skills/*/SKILL.md`)

1. **`uirapia-scan-guard`:** Incremental pre-commit / pre-PR security gate (`uirapia scan --diff` / MCP).
2. **`uirapia-smart-triage`:** Risk-based prioritization combining AST Reachability, EPSS, and CISA KEV with OpenVEX auditability.
3. **`uirapia-safe-remediate`:** Minimal AST/code remediation loop with mandatory re-scan verification.
4. **`uirapia-audit-agentic-config`:** Security review for `mcp.json`, agent skills, GitHub Actions, and Dockerfiles against tool poisoning, prompt injection, and unpinned supply-chain dependencies.

## Included Subagent (`subagents/`)

- **`uirapia-appsec-reviewer.md`:** Read-only AppSec code-review persona for pull requests and local diffs.
