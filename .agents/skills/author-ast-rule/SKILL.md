---
name: author-ast-rule
description: "Authors, validates, and calibrates SAST (Tree-sitter), Secrets, or IaC/MCP security rules under rules/. Use whenever adding or tuning detection rules."
license: Apache-2.0
---

# Author a High-Precision Security Rule

## Steps

1. Read `rules/AGENTS.md` and consult [tree-sitter-patterns.md](./references/tree-sitter-patterns.md) for AST query best practices.
2. Create the rule file under `rules/<domain>/<language>/<rule-id>.yaml` conforming to [rule.schema.json](./assets/rule.schema.json), including `license: Apache-2.0`, `cwe`, `owasp`, `severity`, `confidence`, and `remediation`.
3. Create **paired test fixtures** alongside or in `testdata/corpus/`:
   - Positive (`unsafe.*`): triggers the rule at exact 1-based `(line, column)` positions.
   - Negative (`safe.*`): idiomatic safe code (parameterized queries, comments, mock values) producing **zero** findings.
4. Ensure any regular expression predicates are linear-time DFA compatible (no backreferences or nested ambiguous quantifiers).
5. Run `cargo xtask verify` to confirm all rule and workspace tests pass.
