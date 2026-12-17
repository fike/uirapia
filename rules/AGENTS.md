# Detection Rule Authoring Rules (`rules/`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

- **False Positives Are P0 Bugs:** Prefer structural Tree-sitter AST patterns and context exclusions (comments, test fixtures, mock literals) over naive line regexes.
- **Built-in Rules vs. Declarative YAML Custom Rules (`ADR 0011`):**
  - Built-in rules (`UIRAPIA-*`, 56 catalog entries across 49 YAML metadata descriptors in `rules/` plus 7 `v0.1.0` built-in rules defined in Rust) live in `crates/uirapia-{sast,secrets,sca,iac}` with YAML descriptors under `rules/sast/<ID>.yaml`, `rules/secrets/<ID>.yaml`, or `rules/iac/<target>/<ID>.yaml`. Any new built-in rule MUST update `docs/reference/rules.md` and `site/index.html` (`<strong>N</strong> built-in rules`, verified by `cargo xtask release-check`).
  - Declarative YAML custom SAST rules (`--rules`, `[rules].dirs`, `crates/uirapia-sast/src/yaml_manifest.rs`) use organization prefixes (e.g., `ORG-*`, never shadowing `UIRAPIA-*`), support `prefilters` and `references`, resolve captures `@finding` -> `@sink`/`@vuln` -> first non-`_`, and enforce `QueryCursor::set_match_limit(1024)`.
- **Complete Metadata:** Every rule must specify `id`, `license: Apache-2.0`, `severity`, `confidence`, `cwe`, `owasp`, `message`, `remediation`, and `references`.
- **Mandatory Paired Fixtures:** Every rule must ship with:
  1. Positive fixture(s) (`unsafe`) asserting exact 1-based line and UTF-8 column matches.
  2. Negative fixture(s) (`safe`) proving idiomatic safe code produces zero findings.
- **ReDoS Prevention:** Regular expressions used in `uirapia-secrets` or AST predicates must guarantee linear-time execution (Rust `regex` / `aho-corasick` automata; no catastrophic backtracking).
