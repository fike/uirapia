# Detection Rule Authoring Rules (`rules/`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

- **False Positives Are P0 Bugs:** Prefer structural Tree-sitter AST patterns and context exclusions (comments, test fixtures, mock literals) over naive line regexes.
- **Complete Metadata:** Every rule must specify `id`, `license: Apache-2.0`, `severity`, `confidence`, `cwe`, `owasp`, `message`, `remediation`, and `references`.
- **Mandatory Paired Fixtures:** Every rule `rules/<category>/<rule-id>.yaml` must ship with:
  1. Positive fixture(s) (`unsafe`) asserting exact 1-based line and UTF-8 column matches.
  2. Negative fixture(s) (`safe`) proving idiomatic safe code produces zero findings.
- **ReDoS Prevention:** Regular expressions used in `uirapia-secrets` or AST predicates must guarantee linear-time execution (Rust `regex` / `aho-corasick` automata; no catastrophic backtracking).
