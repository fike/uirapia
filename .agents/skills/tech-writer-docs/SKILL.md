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
   - **Didactic Clarity & 4-Surface Same-PR Parity ("Leave Docs Better Than You Found Them"):** Never defer doc updates to release day. Evaluate all 4 documentation surfaces in every PR (`docs/` Diátaxis + `threat-model.md`/`assurance-case.md`, `rustdoc` doc-tests on public Rust APIs, navigation/`site/`/`integrations/agent-pack/`, and continuous didactic improvement) and record updated files (or `N/A — <reason>`) in `## Documentation & Knowledge Impact`. Break dense multi-clause parenthetical or italic notes (> 2 sentences) into scannable bullets or decision tables, add concrete before/after or CLI examples for new concepts/flags/rules, include troubleshooting/edge-case notes where helpful, and label optional/maintainer-only sections (such as Sumex) explicitly upfront.

3. **Audit Ground Truth Before Writing:**
   - Check live CLI flags and rule metadata:
     ```bash
     cargo run --quiet -p uirapia -- --help
     cargo run --quiet -p uirapia -- rules --format json
     ```
   - Cross-check all numbers against `docs/explanation/benchmarks-and-comparison.md` and `docs/reference/rules.md`. Never fabricate customer claims, benchmarks, or unshipped features.

4. **Keep Navigation & Cross-Links Synchronized:**
   - Register every new or renamed documentation page in both `docs/README.md` and `docs/SUMMARY.md` so GitHub browsing and `mdBook` (`/docs/`) never diverge.
   - When cutting or documenting a release, compile `changelog.d/` fragments into `CHANGELOG.md` (`cargo xtask changelog --version X.Y.Z`), and update `docs/reference/releases.md` and the `#releases` section and `.logo-version` badges in `site/index.html` and `site/404.html` together.
   - Verify no broken relative links (including `../` links inside `docs/`) exist across `docs/` or `site/`.

5. **Enforce Web Accessibility, Modern Web Guidance & Visual Verification (`site/` & `site/mdbook/`):**
   - Consult **Modern Web Guidance** before adding or modifying HTML/CSS/client JS components (`tabs`/`focusgroup`, `popover`, `<dialog>`, responsive `@container` tables, `light-dark()` toggles, copy buttons).
   - Preserve `<meta name="color-scheme" content="light dark">`, single-row scrollable `focusgroup` tabs, semantic `<caption>` inside every `.data-table`, `<h2>` inside `<dialog>`, `@container` responsive tables, declarative copy controls (`command="--copy"` targeting runnable commands only, never sample output), root-scoped `/uirapia/...` paths in `site/404.html`, and `--mono-font` override in `site/mdbook/theme/uirapia-book.css`.
   - Never use `.innerHTML`, `.outerHTML`, `eval()`, `new Function()`, external CDN URLs (`http://`/`https://`), or `@latest` in `site/scripts/` or `site/mdbook/theme/`.
   - Keep `PRODUCT.md`, `DESIGN.md`, and `.impeccable/surfaces/site-index-html.md` synchronized whenever metrics, tabs, or UI components change.
   - Follow **Tag-Driven Release Parity**: when adding features between releases, record user-visible changes as fragments in `changelog.d/<issue>.<category>.md` (compiled into `CHANGELOG.md` at release time via `cargo xtask changelog`) alongside `docs/`, and cut a patch/minor release tag before deploying landing-page claims that require a newer published binary.
   - When `impeccable` and Chromium are installed locally, run `impeccable detect --json` over `site/` and `.site-dist/docs/` and inspect `impeccable shot` renders across mobile (`390x844`), narrow desktop (`900x800`), and desktop (`1280x800`).

6. **Build & Verify Before Finishing:**
   ```bash
   cargo xtask check-docs
   cargo xtask build-site
   cargo xtask verify
   cargo xtask release-check
   ```
   *(When preparing a version-cut PR, pass `--tag vX.Y.Z` to `cargo xtask release-check`.)*
