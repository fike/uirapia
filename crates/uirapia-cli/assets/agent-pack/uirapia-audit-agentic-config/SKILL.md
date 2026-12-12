---
name: uirapia-audit-agentic-config
description: "Audits MCP server configs, SKILL.md/AGENTS.md files, GitHub Actions, Dockerfiles, Kubernetes/Helm, and Terraform/OpenTofu manifests for tool poisoning, prompt injection, and IaC risks."
license: Apache-2.0
---

# Audit AI Agent, CI/CD & Infrastructure Configurations

## Checklist

1. **Run Uirapia First:** Invoke **`uirapia_scan`** (MCP) or `uirapia scan .` on the touched configuration directories, and call **`uirapia_explain_rule`** for any flagged `UIRAPIA-MCP-*`, `UIRAPIA-GHA-*`, `UIRAPIA-DOCKER-*`, `UIRAPIA-K8S-*`, or `UIRAPIA-TF-*` rule.
2. **MCP Servers (`mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `opencode.json` — `UIRAPIA-MCP-001..002`):**
   - Reject unpinned remote package launchers (`npx -y <pkg>@latest`) or shell downloaders in shared configs; pin local verified binaries (such as `"command": "uirapia", "args": ["mcp"]`).
   - Flag hardcoded API tokens or credentials inside `env` blocks; require environment variable references or local secret stores.
   - Verify filesystem/database MCP servers run with least-privilege, workspace-confined, read-only defaults where possible.
3. **Agent Skills & Instructions (`SKILL.md`, `AGENTS.md` — `UIRAPIA-MCP-003`):**
   - Inspect Markdown files for hidden HTML comments, covert exfiltration commands, safety-bypass prompts (*tool poisoning*), and invisible Unicode **Trojan-Source BiDi** overrides (`CVE-2021-42574`).
   - Verify any external plugins rely on operator-pinned `SHA-256` hashes via `uirapia plugin trust` (never executing repo-planted binaries).
4. **GitHub Actions & Dockerfiles (`UIRAPIA-GHA-001..002`, `UIRAPIA-DOCKER-001..002`):**
   - Pin all third-party actions to full 40-character commit SHAs instead of mutable `@main`/`@latest` tags.
   - Reject untrusted `${{ github.event.* }}` or `github.head_ref` interpolated directly into `run:` scripts; pass via step `env:` variables.
   - Reject `USER root` / `USER 0` final container stages and disabled TLS verification (`--insecure`, plaintext HTTP repos).
5. **Kubernetes/Helm & Terraform/OpenTofu (`UIRAPIA-K8S-001..005`, `UIRAPIA-TF-001..005`):**
   - Block `privileged: true`, dangerous Linux capabilities, `hostNetwork`/`hostPID`/`hostPath`, wildcard RBAC `*`, and `:latest` image tags in Kubernetes/Helm YAML.
   - Block `0.0.0.0/0` admin/DB ingress, public S3/GCS/Azure/RDS access, disabled encryption at rest, wildcard IAM `*` / `roles/owner`, and plaintext HTTP/TLS 1.0–1.1 listeners in `.tf`/`.tofu`/`.json`.
