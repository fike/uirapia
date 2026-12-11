---
name: tech-writer-docs
description: "Authors, reviews, and synchronizes Diataxis documentation (docs/), mdBook navigation (docs/SUMMARY.md), and static website copy (site/). Use when writing guides, updating benchmarks or rule catalogs, or editing the GitHub Pages site."
license: Apache-2.0
---

# Technical Writing & Site Synchronization

<!-- SPDX-License-Identifier: Apache-2.0 -->

## Workflow

1. **Select Target Surface & Mode:**
   - **Documentation (`Read` mode):** Place learning guides in `docs/tutorials/`, task recipes in `docs/how-to/`, exact specs in `docs/reference/`, architectural rationale in `docs/explanation/`, threat analysis in `docs/security/`, and ADRs in `docs/adr/`.
   - **Website (`Persuade` mode):** Edit `site/index.html`, `site/404.html`, `site/styles/main.css`, or `site/mdbook/theme/` while honoring `PRODUCT.md` and `DESIGN.md`.

2. **Audit Ground Truth Before Writing:**
   - Check live CLI flags and rule metadata:
     ```bash
     cargo run --quiet -p uirapia -- --help
     cargo run --quiet -p uirapia -- rules --format json
     ```
   - Cross-check all numbers against `docs/explanation/benchmarks-and-comparison.md` and `docs/reference/rules.md`. Never fabricate customer claims, benchmarks, or unshipped features.

3. **Keep Navigation & Cross-Links Synchronized:**
   - Register every new or renamed documentation page in both `docs/README.md` and `docs/SUMMARY.md` so GitHub browsing and `mdBook` (`/docs/`) never diverge.
   - When cutting or documenting a release, update `CHANGELOG.md`, `docs/reference/releases.md`, and the `#releases` section and `.logo-version` badges in `site/index.html` and `site/404.html` together.
   - Verify no broken relative links exist across `docs/` or `site/`.

4. **Enforce Web Accessibility & Defensive JS Hygiene:**
   - Preserve `<meta name="color-scheme" content="light dark">`, `focusgroup` tab semantics, `@container` responsive tables, and declarative copy controls (`command="--copy"`).
   - Never use `.innerHTML`, `.outerHTML`, `eval()`, or `new Function()` in `site/scripts/` or `site/mdbook/theme/`.

5. **Build & Verify Before Finishing:**
   ```bash
   cargo xtask build-site
   cargo xtask sync-agents --check
   cargo xtask release-check
   ```
   *(When preparing a version-cut PR, pass `--tag vX.Y.Z` to `cargo xtask release-check`.)*
