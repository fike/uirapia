# Conflict-Free Changelog Fragments (`changelog.d/`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

To prevent per-PR merge conflicts on `CHANGELOG.md` when multiple Pull Requests run in parallel, contributors and AI agents add a standalone fragment file in `changelog.d/` instead of editing `CHANGELOG.md` directly.

## Naming & Format Convention

Create one Markdown file per user-visible change:

```text
changelog.d/<issue-or-slug>.<category>.md
```

- **`<issue-or-slug>`:** GitHub issue number (preferred, e.g., `85` or `78-87`) or short ASCII identifier (`[A-Za-z0-9_-]+`, 1–80 characters, starting with a letter or digit).
- **`<category>`:** Exact Keep a Changelog section name in lowercase:
  - `added`
  - `changed`
  - `deprecated`
  - `removed`
  - `fixed`
  - `security`
- **SPDX Header:** Start every fragment with `<!-- SPDX-License-Identifier: Apache-2.0 -->` within its first 5 lines (automatically stripped when compiled into `CHANGELOG.md`; enforced by `cargo xtask changelog --check`).
- **Body:** One or more Keep a Changelog bullet lines starting with `- ` (and optional two-space indented sub-bullets/continuations). Do not include `### Category` headings inside fragments.

### Example (`changelog.d/85.fixed.md`)

```markdown
<!-- SPDX-License-Identifier: Apache-2.0 -->

- **CycloneDX 1.6 `--with-vex` Triage Overrides (`#85`):** Apply Baseline and OpenVEX suppression status overrides when emitting CycloneDX VEX documents.
```

## Validation & Release Compilation

```bash
# Validate fragment filenames, categories, and syntax (runs inside `cargo xtask verify`)
cargo xtask changelog --check

# Preview or fold pending fragments into `CHANGELOG.md` under `## [Unreleased]`
cargo xtask changelog --dry-run
cargo xtask changelog

# Cut a release section `## [X.Y.Z] - YYYY-MM-DD`, update compare links, and remove consumed fragments
cargo xtask changelog --version X.Y.Z --dry-run
cargo xtask changelog --version X.Y.Z
```

Note: `cargo xtask release-check --tag vX.Y.Z` fails if any uncompiled fragment files remain in `changelog.d/`.
