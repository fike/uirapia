# ADR 0004: Static Website, Zero-Duplication mdBook Portal, and Tech Writer Agent Harness

<!-- SPDX-License-Identifier: Apache-2.0 -->

- **Status:** Accepted
- **Date:** 2026-12-08
- **License:** Apache-2.0

## Context

Uirapia needs a public website and searchable documentation portal hosted on GitHub Pages (`https://fike.github.io/uirapia/`, publishing to the `gh-pages` branch, following the same zero-ops deployment pattern used in `molock`), while keeping two invariants intact:

1. **Dual-Mode Experience (`Persuade` + `Read`):** First-time visitors (OSS developers, AppSec engineers, and AI Code Agent builders) need an immediate landing page demonstrating Uirapia's fast single-pass engine, empirical 8-repository benchmarks, and one-line installer, while returning practitioners need a structured **Diátaxis** documentation portal (`tutorials/`, `how-to/`, `reference/`, `explanation/`).
2. **Zero-Docker & Supply-Chain Hygiene:** Uirapia ships a single `17.5 MiB` Rust 2024 binary (`#![forbid(unsafe_code)]`) with strict Apache-2.0 licensing (`deny.toml`) and self-dogfooding AppSec scans (`uirapia scan .`). Adding heavy Node.js documentation frameworks or duplicating Markdown documentation across directories would violate both supply-chain minimalism and single-source-of-truth maintenance.

## Considered Alternatives

1. **Node.js / SPA Documentation Framework (Docusaurus, VitePress, Astro):** Rich ecosystem, but introduces large `node_modules` dependency trees, npm supply-chain audit surface, and build-tool churn in a pure-Rust security project. Rejected.
2. **Default `mdBook` at Repository Site Root (`/`):** Simple to deploy (identical to `molock`), but stock `mdBook` is a `Read`-mode book frame that lacks a `Persuade`-mode first-viewport thesis, interactive workflow showcase, and brand-distinct layout. Rejected.
3. **Hybrid Pure Static HTML/CSS/JS Landing Page (`site/`) + Zero-Duplication Custom-Themed `mdBook` (`site/mdbook/` -> `/docs/`) + `cargo xtask build-site` + Tech Writer Agent Harness:** Keeps the root surface bespoke and zero-dependency, compiles `docs/` directly into `/docs/` with zero Markdown duplication, and adds a dedicated `tech-writer` subagent and `tech-writer-docs` skill to keep prose synchronized with CLI truth. **Selected.**

## Decision

1. **Bespoke Root Landing Page (`site/`):**
   - `site/index.html`, `site/404.html`, `site/styles/main.css`, `site/scripts/main.js`, `site/assets/favicon.svg`, and `site/.nojekyll` implement the landing surface in pure standards-based HTML/CSS/JS with zero third-party runtime dependencies or bundlers.
2. **Zero-Duplication `mdBook` Documentation (`docs/SUMMARY.md` + `site/mdbook/`):**
   - `site/mdbook/book.toml` sets `src = "../../docs"` so `docs/` remains the single canonical Markdown source for both GitHub browsing and the published `/docs/` site, styled with `site/mdbook/theme/uirapia-book.{css,js}`.
3. **Deterministic Build & GitHub Pages Workflow (`xtask` + `.github/workflows/docs.yml`):**
   - `cargo xtask build-site [--out <dir>]` (default `.site-dist/`) assembles static assets and runs `mdbook build` via explicit argument arrays (no shell interpolation, zero new Cargo dependencies).
   - `.github/workflows/docs.yml` validates `cargo xtask build-site` on pull requests and publishes `./.site-dist` to `gh-pages` only on `v*` release tags or manual `workflow_dispatch` (preventing unreleased `main` merges from deploying prematurely).
4. **Tech Writer Agent Harness (`.agents/subagents/tech-writer.md` + `.agents/skills/tech-writer-docs/SKILL.md`):**
   - Formalizes Diátaxis stewardship, CLI/benchmark ground-truth verification, and site accessibility/security checks, synchronized across agent adapters via `cargo xtask sync-agents`.

## Consequences

- **Positive:** Zero new Rust crates or `npm` runtime dependencies; zero documentation duplication; strict compliance with `UIRAPIA-JS-*`, `UIRAPIA-GHA-*`, `UIRAPIA-MCP-*`, and Apache-2.0 SPDX checks.
- **Trade-offs / Risks:** Local site builds require `mdbook` on `PATH` (handled automatically in CI via `peaceiris/actions-mdbook`), and `docs/SUMMARY.md` must be updated alongside `docs/README.md` when adding new documentation pages.
- **Security & License Impact:** `Cargo.toml` and `deny.toml` remain unchanged. Client-side JS strictly avoids `.innerHTML`, `.outerHTML`, `eval()`, and `new Function()`, and all `.github/workflows/docs.yml` actions are pinned to immutable major tags without `${{ ... }}` shell interpolation.
