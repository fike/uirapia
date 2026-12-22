# Detection Rule Authoring Rules (`rules/`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

- **False Positives Are P0 Bugs:** Prefer structural Tree-sitter AST patterns and context exclusions (comments, test fixtures, mock literals) over naive line regexes.
- **Built-in Rules vs. Declarative YAML Custom Rules (`ADR 0011`):**
  - Built-in rules (`UIRAPIA-*`) live in `crates/uirapia-{sast,secrets,sca,iac}` with YAML descriptors under `rules/sast/<ID>.yaml`, `rules/secrets/<ID>.yaml`, or `rules/iac/<target>/<ID>.yaml`. Check live catalog counts via `cargo run --quiet -p uirapia -- rules --format json` and keep `docs/reference/rules.md` and `site/index.html` (`<strong>N</strong> built-in rules`) synchronized (enforced by `cargo xtask verify` and `cargo xtask release-check`).
  - Declarative YAML custom SAST rules (`--rules`, `[rules].dirs`, `crates/uirapia-sast/src/yaml_manifest.rs`) use organization prefixes (e.g., `ORG-*`, never shadowing `UIRAPIA-*`), support `prefilters` and `references` (never `ast_matcher`, which is reserved for built-in descriptors), resolve captures `@finding` -> `@sink`/`@vuln` -> first non-`_`, and enforce `#248` bounds (`<= 256 KiB` file, `<= 32 KiB` query, `MAX_CUSTOM_RULES = 512`, `MAX_RULE_FILES = 512`, `MAX_RULE_DIR_DEPTH = 8`, `MAX_RULE_FILE_MATCHES = 1024`, `MAX_QUERY_PROGRESS_TICKS = 4096`, and strict supported Tree-sitter predicate validation).
- **Complete Metadata:** Every rule must specify `id`, `license: Apache-2.0`, `severity`, `confidence`, `cwe`, `owasp`, `message`, `remediation`, and `references`.
- **Mandatory Paired Fixtures:** Every rule must ship with:
  1. Positive fixture(s) (`unsafe`) asserting exact 1-based line and UTF-8 column matches.
  2. Negative fixture(s) (`safe`) proving idiomatic safe code produces zero findings.
- **ReDoS Prevention:** Regular expressions used in `uirapia-secrets` or AST predicates must guarantee linear-time execution (Rust `regex` / `aho-corasick` automata; no catastrophic backtracking).
