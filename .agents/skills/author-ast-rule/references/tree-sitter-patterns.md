# Tree-sitter Structural Rule Patterns

<!-- SPDX-License-Identifier: Apache-2.0 -->

1. **Anchor on Call/Assignment Nodes, Never Raw Text:** Match `(call_expression function: ... arguments: ...)` so comments and string literals mentioning function names never trigger alerts.
2. **Exclude Constant/Safe Arguments:** Filter out compile-time string literals when detecting injection sinks (SQLi, Command Injection, SSRF); require dynamic concatenation, template interpolation, or untrusted identifiers.
3. **Intraprocedural Taint Hints:** Track local bindings within the enclosing function body before escalating `confidence` to `high`.
4. **UTF-8 Coordinates:** Tree-sitter byte offsets and `Point { row, column }` are 0-based byte columns; always convert to 1-based UTF-8 character columns when emitting `uirapia_core::SourcePosition`.
