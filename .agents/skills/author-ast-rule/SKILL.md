---
name: author-ast-rule
description: "Authors, validates, and calibrates built-in Rust or declarative YAML SAST (Tree-sitter), Secrets, or IaC/MCP security rules under rules/. Use whenever adding or tuning detection rules."
license: Apache-2.0
---

# Author a High-Precision Security Rule

## Steps

1. Read `rules/AGENTS.md` and consult [tree-sitter-patterns.md](./references/tree-sitter-patterns.md) for AST query best practices.
2. Choose the right path:
   - **Built-in Engine Rule (`UIRAPIA-*`):** Implement in `crates/uirapia-{sast,secrets,sca,iac}`, add a metadata descriptor under `rules/sast/<rule-id>.yaml`, `rules/secrets/<rule-id>.yaml`, or `rules/iac/<target>/<rule-id>.yaml` conforming to [rule.schema.json](./assets/rule.schema.json), and synchronize the rule table & count in `docs/reference/rules.md` and `site/index.html` (`<strong>N</strong> built-in rules`, enforced by `cargo xtask release-check`).
   - **Declarative YAML Custom SAST Rule (`ADR 0011`):** Use an org-prefixed ID (e.g., `ORG-PY-001`, never shadowing `UIRAPIA-*`), include `license: Apache-2.0`, `cwe`, `owasp`, `severity`, `confidence`, `message`, `remediation`, optional `prefilters`/`references`, and a `Tree-sitter` `query` anchored on `@finding` (fallback `@sink`/`@vuln` -> first non-`_`). Do **not** include `ast_matcher` (reserved for built-in descriptors under `rules/sast/` only and rejected by the custom YAML parser). Enforce `#248` bounds and validation: `<= 256 KiB` file, `<= 32 KiB` query, `MAX_CUSTOM_RULES = 512`, `MAX_RULE_FILES = 512`, `MAX_RULE_DIR_DEPTH = 8`, `MAX_RULE_FILE_MATCHES = 1024`, `MAX_QUERY_PROGRESS_TICKS = 4096`, `QueryCursor::set_match_limit(1024)`, and strict supported Tree-sitter predicates only.
3. Create **paired test fixtures** alongside or in `testdata/corpus/` (follow [curate-rule-corpus](../curate-rule-corpus/SKILL.md) for ground-truth manifest rules and static secret-fixture hygiene):
   - Positive (`unsafe.*`): triggers the rule at exact 1-based `(line, column)` positions.
   - Negative (`safe.*`): idiomatic safe code (parameterized queries, comments, mock values) producing **zero** findings.
4. Ensure any regular expression predicates are linear-time DFA compatible (no backreferences or nested ambiguous quantifiers).
5. Run `cargo xtask verify` (and `cargo xtask release-check` when adding built-in rules) to confirm all rule, catalog parity, and workspace tests pass.
