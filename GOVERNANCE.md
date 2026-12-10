# Project Governance (`GOVERNANCE.md`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

**Uirapia** is an open-source, community-transparent Application Security (AppSec) engine governed in alignment with **The Apache Way** and **OpenSSF Best Practices**. Even while primarily driven by a solo lead maintainer, the project enforces clear architecture, licensing, verification, and issue-tracking standards so every human contributor and AI Code Agent can collaborate predictably.

## 1. Mission & Non-Negotiable Principles

1. **Apache-2.0 Forever:** Every source file, detection rule, agent skill, and protocol adapter is licensed under the [Apache License, Version 2.0](./LICENSE) with zero proprietary or source-available feature gating.
2. **Compiler-Enforced Memory Safety:** `#![forbid(unsafe_code)]` and `deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)` are strictly preserved across workspace crates.
3. **Single-Pass Performance & Compact Core Budget:** Scans must read and decode each file once per scan ($O(F + R)$), avoid container orchestration dependencies, and keep the release binary below the `< 20 MiB` budget ([ADR 0003](./docs/adr/0003-modular-plugins-and-roadmap.md)).
4. **Offline-by-Default Privacy & Agentic Safety:** Core scans never perform unrequested network calls; untrusted code snippets returned via `uirapia mcp` or `uirapia lsp` are sanitized and fenced against indirect prompt injection.

## 2. Governance Model & Roles

Uirapia currently operates under a **Lead Maintainer (BDFL) model with open RFC/ADR stewardship** designed to scale naturally as external contributors join:

- **Users & Reporters:** Anyone opening bug reports, rule requests, false-positive/false-negative reports, or documentation improvements via GitHub Issue Forms.
- **Contributors:** Anyone submitting a DCO-signed Pull Request linked to an English GitHub Issue that passes `cargo xtask verify`.
- **Committers & Module Stewards** *(merit-based)*: Regular contributors with a sustained record of high-quality patches, security hygiene, and review rigor, nominated by existing maintainers via a public GitHub issue or ADR.
- **Lead Maintainer (`@fike`):** Holds final tie-breaking decision authority on releases, security advisories, and roadmap prioritization when consensus cannot be reached.

### Bus-Factor & Continuity Safeguards

To ensure Uirapia remains sustainable even if a maintainer steps back:
- Every non-trivial architectural choice is documented publicly in [`docs/adr/`](./docs/adr/).
- Every build, multi-agent sync, site build, and quality gate is reproducible with one deterministic command (`cargo xtask verify`).
- Releases follow automated GitHub Actions pipelines publishing signed checksum manifests (`SHA256SUMS.txt`).

## 3. Issue-First Engineering & ADR Workflow

1. **English Public Issues First:** All enhancements, bug fixes, detection rules, and refactorings start with an English GitHub Issue using [`.github/ISSUE_TEMPLATE/`](./.github/ISSUE_TEMPLATE/) (except suspected security vulnerabilities, which **must** stay private per [`SECURITY.md`](./SECURITY.md)).
2. **ADRs for Design Decisions:** New workspace crates, heavy dependencies, CLI/MCP/SARIF contract changes, and new detection engines require an Architecture Decision Record in [`docs/adr/`](./docs/adr/) before or alongside implementation.
3. **Explicit Issue Linking:** Commits and Pull Requests should link their tracking issue (`Closes #<id>` or `Refs #<id>`) and assign the appropriate `v0.x.y` Milestone and `area:*` / `kind:*` labels.

## 4. Contribution Integrity & AI Code Agent Accountability

- **Developer Certificate of Origin (DCO):** Every commit must be signed off (`git commit -s`), certifying compliance with Apache-2.0 terms.
- **Human Review & Agentic Attribution:** Contributions authored with AI Code Agents (Antigravity, Claude Code, Cursor, GitHub Copilot, OpenAI Codex, OpenCode, etc.) are held to the exact same verification standard; the submitting developer accepts full responsibility for correctness, security, and licensing (`cargo deny check` via [`deny.toml`](./deny.toml)).
- **Mandatory CI Gate:** No PR is merged unless `cargo xtask verify` (formatting, Clippy `-D warnings`, workspace tests, corpus precision fixtures, `sync-agents --check`, SPDX headers, and `AGENTS.md` size limits) passes completely.

## 5. Release Management & Security Disclosure

- **Versioning & Changelog:** Releases adhere to [Semantic Versioning 2.0.0](https://semver.org/) and document all user-visible changes in [`CHANGELOG.md`](./CHANGELOG.md) and [`docs/reference/releases.md`](./docs/reference/releases.md).
- **Security Policy:** Vulnerability reports and Coordinated Vulnerability Disclosure (CVD) SLAs are governed by [`SECURITY.md`](./SECURITY.md) and [`docs/security/threat-model.md`](./docs/security/threat-model.md).
