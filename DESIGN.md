---
name: Uirapia
description: Single-binary, zero-Docker Rust 2024 AppSec engine presented as an adaptive light-dark optical calibration bench.
colors:
  emerald-jade-light: "#086646"
  emerald-jade-dark: "#3cd89f"
  emerald-ink-light: "#ffffff"
  emerald-ink-dark: "#071912"
  jade-wash-light: "#ddeee7"
  jade-wash-dark: "#112b21"
  signal-vermilion-light: "#b4360a"
  signal-vermilion-dark: "#ff8f5c"
  breach-wash-light: "#f8e6df"
  breach-wash-dark: "#2b1812"
  mineral-rag-bg: "#f2f3ed"
  optical-slate-bg: "#0b0f0e"
  bright-rag-surface: "#fafbf7"
  raised-slate-surface: "#131a18"
  pressed-rag-surface: "#e6e8df"
  recessed-slate-surface: "#1a2421"
  carbon-ink: "#101915"
  mineral-chalk-ink: "#eef1ea"
  graphite-slate-muted: "#394841"
  sage-ash-muted: "#a2b3aa"
  calibration-hairline-light: "#c5cbbd"
  calibration-hairline-dark: "#25332e"
  control-border-light: "#6a7870"
  control-border-dark: "#687971"
  instrument-bezel-light: "#16231d"
  instrument-bezel-dark: "#cfd6c8"
  scroll-track-light: "#e3e6dc"
  scroll-track-dark: "#141c19"
  scroll-thumb-light: "#6a7870"
  scroll-thumb-dark: "#5f756b"
  backdrop-light: "rgb(16 25 21 / 0.74)"
  backdrop-dark: "rgb(6 10 9 / 0.82)"
typography:
  display:
    fontFamily: "Bricolage Grotesque, ui-sans-serif, system-ui, sans-serif"
    fontSize: "clamp(1.95rem, 4.3vw, 3.6rem)"
    fontWeight: 800
    lineHeight: 1.04
    letterSpacing: "-0.035em"
  headline:
    fontFamily: "Bricolage Grotesque, ui-sans-serif, system-ui, sans-serif"
    fontSize: "clamp(1.7rem, 3vw, 2.45rem)"
    fontWeight: 700
    lineHeight: 1.12
    letterSpacing: "-0.025em"
  title:
    fontFamily: "Bricolage Grotesque, ui-sans-serif, system-ui, sans-serif"
    fontSize: "1.35rem"
    fontWeight: 700
    lineHeight: 1.2
    letterSpacing: "-0.02em"
  body:
    fontFamily: "Work Sans, ui-sans-serif, system-ui, sans-serif"
    fontSize: "1rem"
    fontWeight: 400
    lineHeight: 1.6
  label:
    fontFamily: "JetBrains Mono, ui-monospace, SFMono-Regular, Menlo, monospace"
    fontSize: "0.76rem"
    fontWeight: 600
    lineHeight: 1.45
    letterSpacing: "0.04em"
    fontFeature: "tnum"
rounded:
  none: "0px"
spacing:
  xs: "0.25rem"
  sm: "0.5rem"
  md: "1rem"
  lg: "1.5rem"
  xl: "2rem"
  section: "clamp(3rem, 6vw, 4.75rem)"
components:
  button-primary:
    backgroundColor: "{colors.emerald-jade-light}"
    textColor: "{colors.emerald-ink-light}"
    rounded: "{rounded.none}"
    padding: "0.65rem 1.2rem"
    height: "2.75rem"
  button-primary-hover:
    backgroundColor: "{colors.carbon-ink}"
    textColor: "{colors.mineral-rag-bg}"
  button-secondary:
    backgroundColor: "{colors.bright-rag-surface}"
    textColor: "{colors.carbon-ink}"
    rounded: "{rounded.none}"
    padding: "0.65rem 1.2rem"
    height: "2.75rem"
  button-secondary-hover:
    backgroundColor: "{colors.pressed-rag-surface}"
  button-copy:
    backgroundColor: "{colors.mineral-rag-bg}"
    textColor: "{colors.carbon-ink}"
    typography: "{typography.label}"
    rounded: "{rounded.none}"
    padding: "0.35rem 0.7rem"
    height: "2.25rem"
  header-control:
    backgroundColor: "{colors.bright-rag-surface}"
    textColor: "{colors.carbon-ink}"
    rounded: "{rounded.none}"
    padding: "0.45rem 0.8rem"
    height: "2.75rem"
  pill-tolerance:
    backgroundColor: "{colors.bright-rag-surface}"
    textColor: "{colors.carbon-ink}"
    typography: "{typography.label}"
    rounded: "{rounded.none}"
    padding: "0.25rem 0.55rem"
  plate-card:
    backgroundColor: "{colors.bright-rag-surface}"
    textColor: "{colors.carbon-ink}"
    rounded: "{rounded.none}"
    padding: "0.75rem 1rem"
  tab-active:
    backgroundColor: "{colors.bright-rag-surface}"
    textColor: "{colors.carbon-ink}"
    rounded: "{rounded.none}"
    padding: "0.9rem 1.25rem"
---

# Design System: Uirapia

## Overview

**Creative North Star: "The Optical Calibration Bench"**

Uirapia presents application security as an empirical metrology instrument rather than a neon-terminal or marketing-shield spectacle. Every surface—across the static landing site and the custom-themed `mdBook` documentation portal—is built from flat, unblended tonal planes divided by crisp `1px` calibration hairlines and high-contrast instrument bezels. Information sits at high density without visual noise: empirical timings, byte counts, and rule totals align in tabular monospace readouts next to plain, verifiable engineering prose.

The system operates natively in paired `light-dark()` polarity, pairing unbleached mineral rag in daylight with deep optical slate in low light. Both themes share identical geometry, type hierarchy, and hairline framing so switching polarity via `prefers-color-scheme` or the header toggle feels like flipping a physical optical filter rather than loading a different skin. Soft drop shadows, translucent frosted glass, gradient glows, and rounded pill corners are deliberately rejected in favor of razor-sharp `0px` corners and mechanical border-weight transitions.

**Key Characteristics:**
- Adaptive `light-dark()` polarity anchored on mineral rag (`#f2f3ed`) and deep optical slate (`#0b0f0e`), mirrored identically in the `mdBook` theme.
- Zero drop shadows and zero corner rounding (`0px`); hierarchy comes exclusively from tonal surface stepping and `1px` hairline vs. bezel strokes.
- Three-font hierarchy pairing self-hosted `Bricolage Grotesque` display headings, `Work Sans` body copy, and `JetBrains Mono` (`tabular-nums`) telemetry.
- Disciplined two-accent signal grammar: Emerald-Jade for verified states, primary CTAs, and active indicators; Signal Vermilion reserved for warnings and threshold breaches.
- Native HTML/CSS/JS interaction primitives (`popover="auto"`, `focusgroup` tabs, `hidden="until-found"`, `command="--copy"`, container-query table reflow) with full `prefers-reduced-motion` and `forced-colors` support.

## Colors

The palette pairs warm mineral neutrals and cool deep-slate dark neutrals with high-contrast Emerald-Jade verification accents and Signal Vermilion breach accents, resolved through CSS `light-dark()` with `@media (prefers-color-scheme: dark)` fallbacks.

### Primary
- **Emerald-Jade Light** (`#086646`) / **Emerald-Jade Dark** (`#3cd89f`): Primary action fill (`.btn-primary`), inline text links, text selection background, focus-visible rings (`2px` outline), active `mdBook` sidebar markers, verified latency numbers, and `3px` active tab bottom indicators.
- **On-Emerald Ink Light** (`#ffffff`) / **On-Emerald Ink Dark** (`#071912`): High-contrast foreground text and skip-link text placed on solid Emerald-Jade fills.
- **Verified Jade Wash Light** (`#ddeee7`) / **Verified Jade Wash Dark** (`#112b21`): Low-chroma tinted fill for `.plate-status` badges, `.copy-button[data-copied]` feedback, baseline benchmark table rows (`.row-baseline`), and `mdBook` search highlights.

### Secondary
- **Signal Vermilion Light** (`#b4360a`) / **Signal Vermilion Dark** (`#ff8f5c`): Threshold-breach and alert accent used exclusively for elevated memory deltas (`.delta-warn`), CLI alert output (`.code-signal`), exit-code annotation in the dispatch schematic, and copy-failure button states.
- **Threshold Breach Wash Light** (`#f8e6df`) / **Threshold Breach Wash Dark** (`#2b1812`): Subtle alert background paired with Signal Vermilion borders and text when `.copy-button[data-failed]` triggers.

### Neutral
- **Unbleached Mineral Rag** (`#f2f3ed`) / **Deep Optical Slate** (`#0b0f0e`): Root canvas background (`--bg`) across pages, sticky header, and inset code blocks.
- **Bright Rag Paper** (`#fafbf7`) / **Raised Optical Slate** (`#131a18`): Primary elevated plane (`--surface`) for calibration plates, install consoles, tab containers, table wrappers, crate grids, and header controls.
- **Pressed Paper** (`#e6e8df`) / **Recessed Slate** (`#1a2421`): Secondary structural plane (`--surface-alt`) for console headers, plate headers/footers, table column headers, tab strip rails, `mdBook` sidebars, and hover states on secondary buttons.
- **Carbon Ink** (`#101915`) / **Mineral Chalk** (`#eef1ea`): Primary text ink (`--ink`), dark primary-button hover fill, and high-contrast tooltip background (inverted to `--bg` text).
- **Graphite Slate** (`#394841`) / **Sage-Ash** (`#a2b3aa`): Secondary body copy, section leads, channel descriptions, uppercase table column headers, and code comments (`--ink-muted`).
- **Calibration Hairline Light** (`#c5cbbd`) / **Calibration Hairline Dark** (`#25332e`): Standard `1px` internal divider and section boundary (`--rule`) separating rows, header bars, and secondary buttons.
- **Interactive Control Border Light** (`#6a7870`) / **Interactive Control Border Dark** (`#687971`): `>= 3:1` WCAG 1.4.11 non-text contrast border (`--control-border`) for resting utility buttons (`.menu-button`, `.theme-toggle`, `.copy-button`, `.chart-zoom-btn`).
- **Instrument Bezel Light** (`#16231d`) / **Instrument Bezel Dark** (`#cfd6c8`): High-contrast `1px` outer framing stroke (`--rule-strong`) around major instrument enclosures (`.calibration-plate`, `.install-console`, `.tabs`, `.table-wrapper`, `.chart-plate`, `.chart-zoom-dialog`, `.crate-grid`, `.close-band`, `.site-menu`).

### Named Rules
**The Signal Scarcity Rule.** Primary Emerald-Jade marks verified telemetry, active tab indicators, links, and at most one primary button per action cluster; Signal Vermilion appears strictly on threshold breaches, alert examples, and failure states—never as decorative ornament.
**The Adaptive Polarity Rule.** Every surface, ink, hairline, and accent token ships as a paired `light-dark()` value bound to `prefers-color-scheme` and `meta[name="color-scheme"]`, mirrored across both the landing site and the `mdBook` documentation theme.

## Typography

**Display Font:** Bricolage Grotesque (with `ui-sans-serif, system-ui, sans-serif` fallback, weights 600–800)
**Body Font:** Work Sans (with `ui-sans-serif, system-ui, sans-serif` fallback, weights 400–600)
**Label/Mono Font:** JetBrains Mono (with `ui-monospace, SFMono-Regular, Menlo, monospace` fallback, weights 400–600)

**Character:** Self-hosted WOFF2 typography contrasting tightly tracked, high-presence geometric display headlines with crisp humanist body prose and strict `tabular-nums` monospace telemetry.

### Hierarchy
- **Display** (`800` weight, `clamp(1.95rem, 4.3vw, 3.6rem)`, `1.04` line-height, `-0.035em` tracking, `text-wrap: balance`): Hero thesis headline (`h1`) anchoring the first viewport; `404` headline uses `clamp(1.75rem, 3.5vw, 2.5rem)` at `1.1` line-height.
- **Headline** (`700` weight, `clamp(1.7rem, 3vw, 2.45rem)`, `1.12` line-height, `-0.025em` tracking, `text-wrap: balance`): Major section headings (`h2`), paired with `1.02rem` muted lead copy capped at `64ch`.
- **Title** (`700` weight, `1.35rem`, `1.2` line-height, `-0.02em` tracking): Subsection headings inside workflow tab panels (`.panel-copy h3`), mirrored in `mdBook` heading tracking (`-0.02em`) and the `1.2rem` `800`-weight `.site-logo` wordmark.
- **Body** (`400` weight, `1rem`, `1.6` line-height, `56ch–58ch` max measure in leads): Running prose, channel metadata (`0.82rem`), and crate descriptions (`0.88rem`).
- **Label** (`600` weight, `0.76rem`, `1.45` line-height, `+0.04em` tracking, uppercase in table headers): Instrument header strips, tolerance pills (`0.75rem`, `500` weight), table `thead th` labels, version tags (`0.72rem`), and CLI code blocks (`0.78rem–0.83rem`).

### Named Rules
**The Tabular Telemetry Rule.** All code blocks, CLI commands, version tags, table numerics (`.num`), and calibration readouts render in `JetBrains Mono` with `font-variant-numeric: tabular-nums` so benchmarks, timings, and byte sizes align vertically without horizontal jitter.

## Layout

The page uses a single centered calibration column (`min(76rem, 100% - 2.5rem)`) divided vertically by full-bleed `1px` bottom borders (`--rule`). Each `.dossier-section` applies generous vertical breathing room (`clamp(3rem, 6vw, 4.75rem)`), keeping more vertical space above section headings than between headings and their `.section-header` lead (`2rem` bottom margin).

- **Sticky Header:** `4rem` minimum height with single-row flexbox alignment (`1.5rem` gap) and `nowrap` children. A `ResizeObserver` switches `.site-header` between inline navigation (`.is-wide`) and a native `[popover="auto"]` menu anchored below `.menu-button` (with CSS `@media (width >= 60rem)` pre-hydration avoiding desktop `[Menu]` flashes). Below `30rem`, outer gutters and control gaps tighten (`1.5rem` total gutter, `0.5rem` gap); below `25rem`, `.logo-version` hides so `320px` viewports keep zero horizontal overflow with `44×44px` touch targets.
- **Asymmetric Hero Grid:** Two-column grid (`minmax(0, 1.25fr) minmax(0, 0.9fr)` with `clamp(1.5rem, 3.5vw, 2.75rem)` gap) placing thesis, tolerance pills, install console, and CTAs opposite the single-pass calibration plate; collapses to one column below `58rem`.
- **Workflow Bench Split:** Inside `.panel-inner`, prose/facts (`0.9fr`) sit beside terminal code (`1.1fr`) with `1.75rem` gap and `1.5rem` padding; collapses to one column below `52rem` (`1.15rem` padding).
- **Collapsed-Hairline Cell Grids & Benchmark Charts:** `.crate-grid` (`minmax(min(19.5rem, 100%), 1fr)`) forms a zero-gap `auto-fit` matrix with `--rule-strong` borders; `.bench-charts-grid` pairs interactive `.chart-plate` figures collapsing below `68rem`, each opening a native `<dialog closedby="any">` lightbox (`.chart-zoom-dialog`).
- **Container-Driven Table Reflow:** `.table-wrapper` sets `container-type: inline-size`; below `42rem` container width, `.data-table` hides `thead` and turns each `<tr>` into a stacked block card whose cells render uppercase monospace `attr(data-label)` headers above each value.

## Elevation & Depth

This system uses **no drop shadows** (`box-shadow` is absent across `site/styles/main.css`, and `mdBook` explicitly sets `--searchbar-shadow-color: transparent`). Depth and containment are conveyed entirely through flat tonal stepping—stepping from root `--bg` up to elevated `--surface` containers and recessed `--surface-alt` instrument headers—paired with `1px` hairline (`--rule`) vs. strong bezel (`--rule-strong`) borders. Keyboard focus lifts controls above the surface via a crisp `2px solid var(--emerald)` outline offset by `3px`.

### Named Rules
**The Flat Calibration Plane Rule.** Surfaces remain completely flat (`0px` blur, `0` shadows) at rest and on hover; interactive state changes communicate strictly through border-weight shifts (`--rule` to `--rule-strong`), tonal surface steps (`--surface` to `--surface-alt`), and `3px` accent indicators.

## Shapes

Every structural container, interactive button, tab, pill, table wrapper, and popover menu uses **strictly square `0px` corners** (`border-radius` is unapplied across all CSS components). Visual precision comes from sharp rectilinear geometry, two-weight `1px` borders (`--rule` inside components, `--rule-strong` on component perimeters), and `3px` flush-bottom active tab bars.

## Components

Components behave like physical calibration hardware: flat matte plates, mechanical `1px` borders, instantaneous state shifts, and zero decorative motion.

### Buttons
- **Shape:** Square corners (`0px` radius), minimum `2.75rem` (`44px`) touch height on primary/secondary CTAs and header controls (`2.25rem` on inline `.copy-button` triggers, enlarging to `2.75rem` under `pointer: coarse`).
- **Primary (`.btn-primary`):** Solid Emerald-Jade (`--emerald`) fill and border with `--emerald-ink` text, `0.65rem 1.2rem` padding, `600` weight `0.94rem` `Work Sans`.
- **Hover / Focus:** `.btn-primary:hover` inverts cleanly to `--ink` background/border with `--bg` text; `:focus-visible` draws a `2px solid var(--emerald)` outline with `3px` offset.
- **Secondary & Utility (`.btn-secondary`, `.menu-button`, `.theme-toggle`, `.copy-button`):** Filled with `--surface` (or `--bg` for `.copy-button`), `1px solid --rule-strong` (or `--control-border` for header/copy buttons), shifting on hover to `--surface-alt` with `--rule-strong` borders. `.copy-button` swaps inline SVG copy/check icons via `[data-copied]` (emerald tint) and `[data-failed]` (signal tint) while revealing a `.tip` status badge (`opacity` transition `0.16s ease`, disabled under `prefers-reduced-motion: reduce`).

### Chips
- **Style:** Square (`0px` radius) monospace micro-tags with `1px` borders: `.tolerance-pill` (`--surface`, `--rule`, `0.25rem 0.55rem`, `0.75rem`), `.channel-badge` (`--surface-alt`, `--rule`, `0.2rem 0.5rem`, `0.75rem`), `.logo-version` (`--surface`, `--rule`, `0.12rem 0.45rem`, `0.72rem`), and `.plate-status` (`--emerald-tint`, `--emerald`, `0.15rem 0.5rem`, `0.76rem`).
- **State:** Static telemetry readouts; borders map to `ButtonText` under `@media (forced-colors: active)`.

### Cards / Containers
- **Corner Style:** Square (`0px` radius).
- **Background:** `--surface` container body paired with `--surface-alt` header/footer bars (`0.4rem–0.75rem` vertical padding) and `--bg` inset code blocks (`.panel-code`).
- **Shadow Strategy:** None (`0` shadows; tonal stepping + `1px` rules only).
- **Border:** `1px solid var(--rule-strong)` perimeter with `1px solid var(--rule)` internal row/header dividers.
- **Internal Padding:** `0.75rem 1rem` inside `.calibration-plate` rows, `0.65rem 0.85rem` inside `.install-row`, `1.15rem` inside `.crate-cell`, `0.85rem 1rem` inside `.chart-list`, and `clamp(1.5rem, 3vw, 2.25rem)` inside `.close-band`.

### Navigation
- **Style, typography, default/hover/active states, mobile treatment:** Sticky `.site-header` (`--bg`, `1px solid --rule` bottom border) housing the `Bricolage Grotesque` `800`-weight `.site-logo` (`1.2rem`), `.logo-version` pill, `.site-nav`, and `#theme-toggle`. When links fit horizontally (`.is-wide`), `.site-menu` sits inline (`0.45rem 0.75rem` links, `1px solid transparent` shifting to `--rule` on hover). When space narrows, `#site-menu` becomes a `[popover="auto"]` panel (`min(82dvw, 20rem)`, `--surface`, `1px solid --rule-strong`) anchored below `.menu-button`. In `mdBook`, `.uirapia-home-link` bridges back to `/` using a `1px solid --uirapia-control-border` monospace pill (`min-block-size: 3.6rem` / `4.4rem` under `pointer: coarse`, `0.4rem 0.9rem`).

### Workflow Bench (`.tabs`)
- **Style & Behavior:** Full-width `--surface` enclosure framed by `1px solid --rule-strong` with a `--surface-alt` `.tablist` rail. Tabs (`0.9rem 1.25rem`, `600` weight, `1px solid --rule` right dividers) support `ArrowLeft`/`ArrowRight`/Home/End keyboard navigation (`focusgroup="tablist nomemory"`) and horizontal scroll-linked fade masks (`scroll(self inline)`), tightening to `0.85rem 1rem` padding with `2.75rem` min height while remaining a scrollable horizontal rail below `44rem`. Active `[aria-selected="true"]` tabs switch background to `--surface` with a `3px solid var(--emerald)` flush-bottom bar (`Highlight` in `forced-colors`). Inactive `[role="tabpanel"]` elements use `hidden="until-found"` and auto-activate on browser find-in-page (`beforematch`), keeping layout padding strictly on `.panel-inner`.

### Calibration Data Tables (`.table-wrapper` / `.data-table`)
- **Style & Behavior:** Scrollable `--surface` frame (`0.75rem` padding, `1px solid --rule-strong`) with a `--surface-alt` `.table-caption`. Sticky `thead th` cells use uppercase `0.76rem` `JetBrains Mono` (`0.04em` tracking); `thead th:first-child` pins at `inset-inline-start: 0` (`z-index: 3`) while sticky `tbody th` cells lock row labels on horizontal scroll. Baseline rows (`.row-baseline`) wash with `--emerald-tint`; numeric columns (`.num`) right-align in `tabular-nums`. Below `42rem` container width, rows stack vertically with sticky row headers and generated `data-label` headings.

## Do's and Don'ts

### Do:
- **Do** preserve `0px` square corners and flat tonal layering (`--bg` -> `--surface` -> `--surface-alt`) bounded by `1px` `--rule` and `--rule-strong` strokes across every UI surface.
- **Do** format all numbers, timings, rule counts, memory figures, and CLI snippets in `JetBrains Mono` with `font-variant-numeric: tabular-nums`.
- **Do** support both `light` and `dark` color schemes via `light-dark()` tokens and `meta[name="color-scheme"]`, keeping `mdBook` (`uirapia-book.css`) synchronized with the exact same palette hexes.
- **Do** maintain accessible keyboard and platform ergonomics: `:focus-visible` outlines (`2px solid var(--emerald)`), `prefers-reduced-motion: reduce` overrides, `forced-colors: active` border rules, and `hidden="until-found"` panel padding isolated inside `.panel-inner`.
- **Do** trace every displayed benchmark, latency, and rule count directly to empirical repository documentation (`docs/explanation/benchmarks-and-comparison.md` and `docs/reference/rules.md`).

### Don't:
- **Don't** add `box-shadow`, glassmorphism `backdrop-filter`, or soft elevation halos to cards, tables, buttons, or popovers.
- **Don't** apply rounded corners (`border-radius`) to buttons, pills, plates, consoles, tabs, or containers.
- **Don't** use Signal Vermilion (`#b4360a` / `#ff8f5c`) for decorative highlights or primary actions; reserve it strictly for threshold warnings, CLI alerts, and copy failures.
- **Don't** inject icon fonts, emoji glyphs, or unbundled external JS/CSS CDNs; keep icons as inline `<svg>` and fonts self-hosted under `site/assets/fonts/`.
- **Don't** introduce commercial pricing tiers, customer logo walls, or fabricated metrics that violate `PRODUCT.md` evidence boundaries.
