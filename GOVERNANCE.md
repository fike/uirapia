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

### Current Role Roster & Responsibilities

| Role | Assignee | Responsibilities |
| :--- | :--- | :--- |
| **Lead Maintainer, Security Officer & Release Manager** | Fernando Ike (`@fike`) | Final ADR/architecture approval, GitHub Security Advisory & CVE triage, release tagging, `crates.io` publishing, and supply-chain policy (`deny.toml`) oversight. |
| **Committers & Module Stewards** | *Open (merit-based)* | Pull request review, issue triage, rule/corpus maintenance, and crate stewardship after sustained quality contributions. |
| **Contributors** | Community & AI-assisted authors | Submitting DCO-signed, issue-linked PRs that include tests and pass `cargo xtask verify`. |
| **Users & Reporters** | Community | Filing bug reports, enhancement requests, and private vulnerability disclosures per [`SECURITY.md`](./SECURITY.md). |

### Bus-Factor & Access Continuity Plan (`< 7-Day Continuity Guarantee`)

To guarantee that issue triage, PR merges, and new releases can resume within **7 days** even if a primary maintainer becomes unavailable (`access_continuity`):
- **Escrowed Administrative Continuity:** GitHub repository administrative recovery credentials (`2FA` hardware key backup) and `crates.io` maintainer succession instructions are maintained in offline encrypted escrow for designated successor access within 7 days.
- **Keyless OIDC Release Signing:** Official releases sign checksum manifests using ephemeral GitHub OIDC certificates (`Sigstore Cosign` + GitHub `SLSA Build Provenance` in [`.github/workflows/release.yml`](./.github/workflows/release.yml)), ensuring **no long-lived private release-signing keys sit exclusively on one maintainer's machine**.
- **Complete Public Technical Documentation:** Every non-trivial architectural decision lives in [`docs/adr/`](./docs/adr/), and every build, multi-agent sync, site build, coverage check, and CI check is encoded deterministically in `cargo xtask verify` under irrevocable [Apache-2.0](./LICENSE) terms.

## 3. Issue-First Engineering & ADR Workflow

1. **English Public Issues First:** All enhancements, bug fixes, detection rules, and refactorings start with an English GitHub Issue using [`.github/ISSUE_TEMPLATE/`](./.github/ISSUE_TEMPLATE/) (except suspected security vulnerabilities, which **must** stay private per [`SECURITY.md`](./SECURITY.md)).
2. **Two-Tier Issue Hierarchy (Umbrella vs. Atomic):**
   - **Umbrella / Tracking Issues:** Coordinate multi-issue campaigns (pre-release audits, cross-crate initiatives, ADR rollouts) via a checklist or table of sub-issues. Umbrella issues do not receive direct feature/bugfix PRs—child issues and PRs reference them with `Refs #<umbrella>`.
   - **Atomic Issues:** File **one atomic GitHub Issue per distinct bug, root cause, or verifiable feature** rather than bundling unrelated defects under catch-all crate issues, so triage priority, labels, milestones, backports, reverts, and changelogs remain independent.
3. **Focused PRs ("One Logical Change" & `git revert` Test):** Pair each atomic issue with one focused Pull Request (`Closes #<id>`). Before opening a PR, apply the **`git revert` test**: if reverting the PR for a regression would undo unrelated fixes or features, split it. Separate pure preparatory refactors from behavior changes into their own PR where practical, and close multiple issues in one PR only when they share the exact same root cause or are duplicates.
4. **ADRs for Design Decisions:** New workspace crates, heavy dependencies, CLI/MCP/SARIF contract changes, and new detection engines require an Architecture Decision Record in [`docs/adr/`](./docs/adr/) before or alongside implementation.
5. **Explicit Issue Linking, Merge Policy & Release Isolation:**
   - Link every PR to its atomic issue (`Closes #<id>`) and optional tracking umbrella (`Refs #<umbrella>`), with the appropriate `v0.x.y` Milestone and `area:*` / `kind:*` labels.
   - Prefer **Squash-and-merge** for atomic PRs (preserving DCO `Signed-off-by` trailers) so every commit on `main` compiles, passes CI, and stays `git bisect`-safe and `git revert`-safe. Verified GitHub repository defaults: `allow_squash_merge: true`, `squash_merge_commit_message: COMMIT_MESSAGES`, `squash_merge_commit_title: COMMIT_OR_PR_TITLE`. Automated PR size labels (`size/XS`–`size/XL`, excluding lockfiles, corpus, generated adapters, and static assets) and non-blocking atomic-scope/4-surface documentation reminders run via [`.github/workflows/pr-guardrails.yml`](./.github/workflows/pr-guardrails.yml).
   - Keep release-cut PRs (`chore/release-vX.Y.Z`) strictly isolated from functional bug fixes and features.
   - **Always-Releasable `main` (Continuous Release-Readiness):** Every functional PR ships complete—code, 4-layer regression tests, `fuzz/` caller parity, a **4-Surface Documentation Matrix** evaluation in `.github/PULL_REQUEST_TEMPLATE.md` (`docs/` & `threat-model.md`, `rustdoc` doc-tests, navigation/`site/`/`agent-pack/`, and leaving touched docs clearer than found), and a `changelog.d/` fragment—so `main` remains continuously releasable and cutting `chore/release-vX.Y.Z` stays strictly mechanical without big-bang pre-release sweeps.

## 4. Contribution Integrity & AI Code Agent Accountability

- **Developer Certificate of Origin (DCO):** Every commit must be signed off (`git commit -s`), certifying compliance with Apache-2.0 terms.
- **Human Review & Agentic Attribution:** Contributions authored with AI Code Agents (Antigravity, Claude Code, Cursor, GitHub Copilot, OpenAI Codex, OpenCode, etc.) are held to the exact same verification standard; the submitting developer accepts full responsibility for correctness, security, and licensing (`cargo deny check` via [`deny.toml`](./deny.toml)).
- **Mandatory CI Gate:** No PR is merged unless `cargo xtask verify` (formatting, workspace + `fuzz/` Clippy `-D warnings`, workspace & live rule-catalog parity tests, `check-docs` `docs/`/`site/`/MSRV parity, `changelog.d/`, `sync-agents --check`, SPDX headers, and `AGENTS.md` size limits) passes completely.

## 5. Release Management & Security Disclosure

- **Versioning & Changelog:** Releases adhere to [Semantic Versioning 2.0.0](https://semver.org/). User-visible PRs record conflict-free fragments in [`changelog.d/`](./changelog.d/README.md) enforced continuously by `cargo xtask verify` / `cargo xtask check-docs` and compiled mechanically into [`CHANGELOG.md`](./CHANGELOG.md) at release time via `cargo xtask changelog`, alongside [`docs/reference/releases.md`](./docs/reference/releases.md) and [`ROADMAP.md`](./ROADMAP.md).
- **Security Policy:** Vulnerability reports and Coordinated Vulnerability Disclosure (CVD) SLAs are governed by [`SECURITY.md`](./SECURITY.md), [`docs/security/assurance-case.md`](./docs/security/assurance-case.md), and [`docs/security/threat-model.md`](./docs/security/threat-model.md).
