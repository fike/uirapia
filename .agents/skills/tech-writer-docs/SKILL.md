---
name: tech-writer-docs
description: "Authors, reviews, and synchronizes Diataxis documentation (docs/), mdBook navigation (docs/SUMMARY.md), and static website copy (site/) with AppSec clarity. Use when writing guides, updating benchmarks or rule catalogs, or editing the GitHub Pages site."
license: Apache-2.0
---

# Technical Writing & Site Synchronization

<!-- SPDX-License-Identifier: Apache-2.0 -->

## Workflow

1. **Select Target Surface & Mode:**
   - **Documentation (`Read` mode):** Place learning guides in `docs/tutorials/`, task recipes in `docs/how-to/`, exact specs in `docs/reference/`, architectural rationale and conceptual primers in `docs/explanation/`, threat analysis in `docs/security/`, and ADRs in `docs/adr/`.
   - **Website (`Persuade` mode):** Edit `site/index.html`, `site/404.html`, `site/styles/main.css`, or `site/mdbook/theme/` while honoring `PRODUCT.md` and `DESIGN.md`.

2. **Bridge Traditional AppSec & Agentic Concepts Clearly:**
   - Never drop modern acronyms (`MCP`, `SKILL.md`, `EPSS`, `CISA KEV`, `OpenVEX`, `SSVC`, `CSAF`, `AIBOM`, `OmniBOR`) unexplained on first mention; expand or link to `docs/explanation/appsec-concepts-and-glossary.md`.
   - Always distinguish the two roles of `MCP` (auditing untrusted `mcp.json` vs. serving local offline `uirapia mcp`), explain `<untrusted_code_snippet>` prompt-injection fencing and offline vs. explicit-sync trust boundaries in concrete AppSec terms, and use the honest term **Workspace Import Reachability**.
   - Keep `README.md` concise as a landing page; place full install/attestation recipes, flag catalogs, and architectural deep dives in `docs/`.
   - Ensure all example fingerprints use valid **64-character `SHA-256` hex** strings and all example CI/CLI workflows are copy-paste executable (e.g., installing `uirapia` before running it, targeting release archives with `gh attestation verify`).

3. **Audit Ground Truth Before Writing:**
   - Check live CLI flags and rule metadata:
     ```bash
     cargo run --quiet -p uirapia -- --help
     cargo run --quiet -p uirapia -- rules --format json
     ```
   - Cross-check all numbers against `docs/explanation/benchmarks-and-comparison.md` and `docs/reference/rules.md`. Never fabricate customer claims, benchmarks, or unshipped features.

4. **Keep Navigation & Cross-Links Synchronized:**
   - Register every new or renamed documentation page in both `docs/README.md` and `docs/SUMMARY.md` so GitHub browsing and `mdBook` (`/docs/`) never diverge.
   - When cutting or documenting a release, update `CHANGELOG.md`, `docs/reference/releases.md`, and the `#releases` section and `.logo-version` badges in `site/index.html` and `site/404.html` together.
   - Verify no broken relative links (including `../` links inside `docs/`) exist across `docs/` or `site/`.

5. **Enforce Web Accessibility & Defensive JS Hygiene:**
   - Preserve `<meta name="color-scheme" content="light dark">`, `focusgroup` tab semantics, `@container` responsive tables, and declarative copy controls (`command="--copy"`).
   - Never use `.innerHTML`, `.outerHTML`, `eval()`, or `new Function()` in `site/scripts/` or `site/mdbook/theme/`.

6. **Build & Verify Before Finishing:**
   ```bash
   cargo xtask build-site
   cargo xtask sync-agents --check
   cargo xtask release-check
   ```
   *(When preparing a version-cut PR, pass `--tag vX.Y.Z` to `cargo xtask release-check`.)*
