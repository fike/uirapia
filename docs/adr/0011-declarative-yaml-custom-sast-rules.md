<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR 0011: Declarative YAML Custom SAST Rule Packs (`--rules` & `[rules]`)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Deciders:** Uirapia maintainers
- **License:** Apache-2.0

## Context

Per [ADR 0003](./0003-modular-plugins-and-roadmap.md), engineering teams frequently need organization-specific SAST policies (banned internal crypto helpers, unsafe framework wrappers, custom taint sinks, compliance invariants) without forking Uirapia, recompiling Rust binaries, or embedding a `~45 MiB` `OPA/Rego` runtime.

At the same time, introducing custom rules must preserve Uirapia's defining guarantees:
1. **Single-pass `O(F + R)` I/O & CST reuse:** Never re-read or re-parse source files separately for custom rules (`O(F * R)`), and skip CST construction completely when neither built-in nor custom prefilters match.
2. **Zero unvetted dependencies & `< 20 MiB` release binary budget:** Avoid deprecated DOM YAML crates (e.g. `serde_yaml`) and YAML anchor/alias bomb surfaces.
3. **Explicit failure semantics & STRIDE containment:** Reject invalid YAML, unknown fields, colliding rule IDs, symlink escapes, workspace-escaping `uirapia.toml` `[rules].dirs`, and malformed `Tree-sitter` S-expressions with exit code `2` (never silent pass).

## Considered Alternatives

1. **Embed `OPA/Rego` or `serde_yaml` DOM Evaluator:** Adds heavy dependencies or deprecated YAML crates with anchor/alias expansion bombs and requires serializing every CST into a JSON/Rego value per file. Rejected.
2. **Second-Pass File Walk for Custom Rules (`scan_custom_only`):** Reads and parses files twice whenever custom rules are loaded, breaking `O(F + R)` cache locality and inflating peak RSS. Rejected.
3. **Zero-Dependency Bounded YAML Manifest Parser + Startup-Compiled `tree_sitter::Query` + Single-Pass CST Sharing:** Parse declarative Apache-2.0 YAML rule files in `uirapia-sast` using a strict, bounded, anchor-free YAML parser; compile `tree_sitter::Query` objects once per grammar; gate parsing with `Aho-Corasick` prefilters; and evaluate active queries inside the exact same `with_parsed_tree` CST callback used by built-in rules. **Selected.**

## Decision

1. **Declarative Rule Schema (`uirapia-sast::yaml_manifest`):**
   - Support `.yaml` and `.yml` manifests (single-document or `---` multi-document) with top-level keys:
     - Required scalars: `id`, `severity`, `confidence`, `cwe`, `message`, `remediation`, `query`
     - Optional scalars: `license`, `engine` (if set, must be `sast`), `owasp`
     - Required list: `languages`
     - Optional lists: `prefilters`, `references`
   - Enforce `MAX_RULE_FILE_BYTES = 256 KiB`, `MAX_QUERY_BYTES = 32 KiB`, `MAX_CUSTOM_RULES = 512`, `MAX_RULE_DIR_DEPTH = 8`, reject unknown keys and YAML anchors/aliases (`&` / `*`), and sanitize `message` / `remediation` / `owasp` / `references` against terminal/control escape smuggling.
2. **Startup Compilation & Single-Pass CST Sharing (`uirapia-sast::custom_rules`):**
   - Compile `tree_sitter::Query` once per target grammar (`python`, `javascript`, `typescript`, `ts`, `tsx`, `go`, `rust`, `java`, `php`, `c`, `cpp`, `ruby`) alongside optional per-grammar `Aho-Corasick` `prefilters`.
   - Select the reported location anchor capture in deterministic order: `@finding` -> `@sink` / `@vuln` -> first capture not starting with `_` -> capture `0`. Require at least one capture per query.
   - Evaluate matches inside each language's single `with_parsed_tree` callback with `QueryCursor::set_match_limit(1024)` to prevent pathological S-expression backtracking.
3. **Workspace Configuration (`uirapia.toml`), CLI, SARIF 2.1.0, MCP, and LSP:**
   - Extend `UirapiaConfig` (`uirapia-core`) with `[rules]\ndirs = [...]`, resolved and strictly **confined inside the workspace root** with per-component `symlink_metadata` symlink rejection and canonical prefix verification.
   - Add repeatable `--rules <PATH>` to `uirapia scan` and `uirapia rules` (with symlink rejection on walked files/directories) and optional confined `rules_dir` on MCP `uirapia_scan`.
   - Reject collisions with built-in or duplicate custom rule IDs (exit code `2`), and expose all loaded custom rule `RuleMetadata` entries in `uirapia rules`, SARIF 2.1.0 `tool.driver.rules`, `uirapia_list_rules`, `uirapia_explain_rule`, and in-memory `uirapia lsp` diagnostics.

## Security & Supply-Chain Consequences

- **Supply Chain (`Cargo.lock`):** Zero new external crates (`0` changes to root `Cargo.lock`); release binary remains below the `20 MiB` budget (`ADR 0003`).
- **Threat Model (`docs/security/threat-model.md`):**
  - **Tampering / Path Traversal:** `[rules].dirs` in untrusted repositories cannot escape `workspace_root` via `..` or symlinks; operator `--rules` paths also reject symlinked directories/files.
  - **Spoofing:** Custom rules cannot shadow built-in `UIRAPIA-*` rule IDs.
  - **Repudiation:** Invalid YAML syntax, unknown keys, unsupported languages, empty captures, or invalid `Tree-sitter` S-expressions fail loudly with exit code `2`.
  - **Denial of Service:** Bounded rule bytes, rule counts, directory depth, prefilters, and `QueryCursor` match limits (`1024`) bound CPU/RAM overhead.
  - **Prompt / Terminal Injection:** Rule `message`, `remediation`, and `references` are sanitized via `sanitize_snippet` and fenced in MCP responses.
