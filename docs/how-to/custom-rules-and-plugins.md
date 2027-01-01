# How-To: Custom YAML SAST Rules & Zero-Trust Subprocess Plugins

<!-- SPDX-License-Identifier: Apache-2.0 -->

Uirapia stays under `20 MiB` and 100% offline in core while supporting **two distinct extensibility paths**:
1. **Declarative YAML Custom SAST Rules ([ADR 0011](../adr/0011-declarative-yaml-custom-sast-rules.md)):** Add org-specific `Tree-sitter` code checks that run in-process on Uirapia's shared single-pass **Concrete Syntax Tree (`CST`)** with zero extra runtime overhead.
2. **Zero-Trust Subprocess Plugins ([ADR 0009](../adr/0009-zero-trust-subprocess-plugin-dispatcher.md)):** Integrate heavy or networked external auditors (such as Cloud CSPM or live Kubernetes cluster probes) behind a `SHA-256`-pinned, symlink-free subprocess boundary.

> **New to Uirapia's `SHA-256`-pinned plugin boundary?** Read [Zero-Trust Subprocess Plugins](../explanation/appsec-concepts-and-glossary.md#32-zero-trust-subprocess-plugins-uirapia-plugin).

---

## 1. Authoring & Running Declarative YAML Custom SAST Rules

Commit custom `.yaml` / `.yml` rule manifests inside your repository (for example, `.uirapia/rules/org-crypto.yaml`). Multi-document (`---`) files are supported.

### Tree-sitter Queries in 60 Seconds (No Compiler Background Needed)

You do not need compiler expertise to write a custom rule. A `Tree-sitter` query matches the **shape of code** as a nested tree—for example, `hashlib.md5(data)` parses as:

```text
call
 └── function: attribute
      ├── object:    identifier ("hashlib")
      └── attribute: identifier ("md5")
```

Only three pieces appear in the YAML rule below:

| Piece | Example | What It Does |
| :--- | :--- | :--- |
| **Node & field names** | `(call function: (attribute ...) ...)` | Matches real syntax nodes (ignoring comments and plain text). |
| **Capture names (`@...`)** | `@mod`, `@fn`, `@finding` | Labels a node so you can inspect it or report its line/column (`@finding` marks the highlighted span). |
| **Predicates** | `(#eq? @mod "hashlib")` | Checks the captured text equals (or matches via `#match?`) the string you care about. |

### 1.1. Write a Custom Rule Manifest

```yaml
# SPDX-License-Identifier: Apache-2.0
id: ORG-PY-001
license: Apache-2.0
engine: sast
languages: [python]
severity: high
confidence: high
cwe: CWE-327
owasp: "A02:2021"
message: "Banned legacy `hashlib.md5()` helper invoked."
remediation: "Replace with `hashlib.sha256()` or `hashlib.blake2b()`."
references:
  - https://cwe.mitre.org/data/definitions/327.html
prefilters:
  - hashlib.md5
query: |
  (call
    function: (attribute
      object: (identifier) @mod
      attribute: (identifier) @fn) @finding
    (#eq? @mod "hashlib")
    (#eq? @fn "md5"))
```

Key authoring rules:
- **Rule IDs:** Use an organization prefix (e.g., `ORG-PY-001`). The entire `UIRAPIA-` prefix is reserved (case-insensitively); using `UIRAPIA-*` or duplicating rule IDs fails loudly with exit code `2`.
- **`languages`:** Accepts `python` (`py`), `javascript` (`js`, `jsx`), `typescript` (compiles against **both** `.ts`/`.mts`/`.cts` and `.tsx`), `ts` (`.ts`, `.mts`, `.cts` only), `tsx` (`.tsx` only), `go` (`golang`), `rust` (`rs`), `java`, `php`, `c`, `cpp` (`c++`, `cxx`), and `ruby` (`rb`).
- **`prefilters` (optional, recommended):** Literal substrings checked in a single `AhoCorasick` pass before executing matching `Tree-sitter` queries so non-matching files or rules skip query evaluation completely.
- **Supported `Tree-sitter` predicates:** `#eq?`, `#not-eq?`, `#any-eq?`, `#any-not-eq?`, `#match?`, `#not-match?`, `#any-match?`, `#any-not-match?`, `#any-of?`, and `#not-any-of?`. Unsupported predicates or directives (such as `#contains?`, `#equals?`, `#is?`, `#is-not?`, or `#set!`) are rejected at compile time with exit code `2`.
- **Capture precedence:** Findings anchor on `@finding` -> `@sink` / `@vuln` -> first non-`_` capture.
- **Security limits:** Files `<= 256 KiB` opened as bounded non-symlink regular files (`O_NOFOLLOW`), queries `<= 32 KiB`, block scalars `<= 64 KiB`, max `512` custom rules, max `512` rule files, max `4096` traversed directory entries, max directory depth `8`, duplicate keys and YAML anchors/aliases (`&`/`*`) rejected, `1024` emitted matches per rule per file, and `QueryCursor` capped with a progress work budget.

> **Watch out for the `languages: [typescript]` TSX-only node trap:** Because `typescript` compiles the query against **both** `.ts` and `.tsx` grammars, queries referencing TSX-only CST nodes (`jsx_element`, `jsx_self_closing_element`, `jsx_attribute`) will fail compilation on `.ts`. Target `languages: [tsx]` for JSX/TSX rules or `languages: [ts]` for TypeScript-only rules.

### 1.2. Enable via `uirapia.toml` or `--rules`

For team-wide enforcement, configure `[rules].dirs` in `uirapia.toml` (accepts both directories and individual `.yaml`/`.yml` files confined inside the workspace root with zero symlinks):

```toml
[rules]
dirs = [".uirapia/rules"]
```

Or load an ad-hoc pack from the CLI (`--rules` is repeatable and allows paths outside the workspace root while still rejecting symlinks):

```bash
# Verify the custom rule compiles and registers cleanly
uirapia rules --rules .uirapia/rules

# Run a scan with the custom pack
uirapia scan . --rules .uirapia/rules --fail-on high
```

Once listed in `[rules].dirs`, custom rules automatically participate in `uirapia scan` (including `--format sarif` `driver.rules`), `uirapia rules`, `uirapia lsp`, and `uirapia mcp` (`uirapia_list_rules`, `uirapia_explain_rule`, and `uirapia_scan` with optional confined `rules_dir`).

### 1.3. Test & Debug a Custom Rule (Paired `unsafe` / `safe` Check)

Always test new custom rules against both an **`unsafe` positive fixture** and a **`safe` false-positive trap** so comments or safe APIs never trigger noise:

```bash
mkdir -p tests

# Positive case: should trigger ORG-PY-001 (exit 1)
printf 'import hashlib\ndef digest(data):\n    return hashlib.md5(data).hexdigest()\n' > tests/unsafe.py

# Negative case: safe API + commented mention -> should produce 0 findings
printf 'import hashlib\n# hashlib.md5(data) is banned here\ndef digest(data):\n    return hashlib.sha256(data).hexdigest()\n' > tests/safe.py

uirapia scan ./tests --rules .uirapia/rules --format text
uirapia rules explain ORG-PY-001 --rules .uirapia/rules
```

Expected output: `tests/unsafe.py` reports `1` `ORG-PY-001` finding and exits `1`, while `tests/safe.py` reports `0` findings.

If a custom rule does not behave as expected:
1. **Verify `languages`:** Confirm the `languages` array covers the target extension (`typescript` compiles against both `.ts`/`.mts`/`.cts` and `.tsx`; use `ts` or `tsx` to target one individually).
2. **Isolate `prefilters`:** Temporarily clear `prefilters` to confirm whether a literal substring skipped the file or the `Tree-sitter` query itself missed the pattern.
3. **Inspect CST node kinds:** Run `tree-sitter parse tests/unsafe.py` (or the Tree-sitter Playground) to verify exact AST node names and ensure `@finding` wraps the intended node.

---

## 2. Managing Zero-Trust External Subprocess Plugins (`uirapia plugin`)

External plugins follow the `uirapia-<name>` naming convention and live strictly in the operator's trusted plugin directory (`~/.uirapia/plugins/` by default, overridable via `--plugin-dir <DIR>` or `UIRAPIA_PLUGIN_DIR`, both of which must be absolute paths without `..` — empty, relative, or parent-traversing values are rejected with exit `2`). On Unix, Uirapia creates missing plugin directory components one by one with `0o700` permissions (never traversing symlinked parents) and `plugins.toml` atomically with `0o600` permissions, and refuses symlinked plugin directories, non-OS symlinked ancestor directories (preserving standard OS root aliases such as `/tmp -> /private/tmp`), or group/world-writable (`0o022`) targets. Uirapia **never** loads plugins from a scanned repository.

### 2.1. Register (`trust`) and Verify (`verify` / `list`) a Plugin

```bash
# Copy a verified plugin binary into ~/.uirapia/plugins/ (mode 0700) and pin its SHA-256 in plugins.toml (mode 0600)
uirapia plugin trust ./bin/uirapia-aws-cspm \
  --name aws-cspm \
  --version 0.4.0 \
  --description "Read-only AWS IAM & S3 posture auditor"

# List registered plugins and check their pinned SHA-256 digests (100% offline)
uirapia plugin list
uirapia plugin list --format json

# Re-verify every pinned plugin (writes ok/FAIL to stdout; exits 0 if all digests match without symlinks, 1 on mismatch)
uirapia plugin verify
uirapia plugin verify aws-cspm
```

### 2.2. Run a Verified Plugin (`uirapia plugin run`)

Before spawning a trusted plugin, Uirapia applies these runtime guardrails:

- **Pre-spawn verification:** Loads `uirapia.toml` `[scan].fail_on` and `--baseline`, then re-verifies the binary's `SHA-256` digest against `plugins.toml` (exiting `2` on mismatch, symlink, or group/world-writable mode).
- **Minimal child environment:** Clears ambient parent variables (`env_clear()`) before spawning the plugin and forwards only a safe allowlist (`PATH`, `HOME`, `USERPROFILE`, `TMPDIR`, `TEMP`, `TMP`, `LANG`, `LC_*`, `TERM`, `NO_COLOR`, `TZ`, `SSL_CERT_FILE`, `SSL_CERT_DIR`, Windows `SYSTEMROOT`/`COMSPEC`/`PATHEXT`) plus `UIRAPIA_PLUGIN_PROTOCOL=v1`. Operators can explicitly opt specific extra variables in via comma-separated `UIRAPIA_PLUGIN_PASS_ENV` (dynamic loader vars such as `LD_PRELOAD`/`DYLD_INSERT_LIBRARIES` and `UIRAPIA_PLUGIN_PROTOCOL`/`UIRAPIA_PLUGIN_PASS_ENV` remain permanently blocked).
- **Bounded `stdio` & timeouts:** Caps `stdout` at `32 MiB`, drains `stderr` completely with `64 KiB` retention, and enforces `--timeout-secs >= 1` (default `120`s; `0` exits `2`) without blocking on detached grandchildren.
- **Supported output formats:** Ingests `SARIF 2.1.0` or Uirapia `Finding` JSON, supporting `--format text|json|sarif` and `-o/--output <FILE|->`.
- **Cross-engine scrubbing:** Strips ANSI/BiDi controls and scrubs secrets across all finding string fields (`rule_id`, `path`, `owasp`, `message`, `remediation`, `snippet`, `fingerprint`, `legacy_fingerprint`, `purl`, `vex_status`) and `stderr`.

```bash
# Pass a specific env var to a trusted plugin explicitly when needed
UIRAPIA_PLUGIN_PASS_ENV=AWS_PROFILE uirapia plugin run aws-cspm \
  --format sarif \
  --fail-on high \
  --timeout-secs 90 \
  -o aws-cspm.sarif \
  -- --region us-east-1

# Remove a plugin entry and executable when no longer needed
uirapia plugin remove aws-cspm
```

Over `uirapia mcp`, AI coding agents can call `uirapia_list_plugins` and `uirapia_run_plugin` on already-trusted plugins, while `trust` and `remove` remain strictly CLI-only so an untrusted repository can never escalate privileges.

### 2.3. Authoring an External Plugin (`uirapia-plugin/v1` Contract)

Any standalone executable can integrate with `uirapia plugin`, `--format sarif|json|text`, `.uirapia-baseline.json`, and `uirapia mcp` by following the `uirapia-plugin/v1` contract ([ADR 0009](../adr/0009-zero-trust-subprocess-plugin-dispatcher.md)):

- **Executable naming:** Name the binary `uirapia-<name>` (`[a-z0-9][a-z0-9_-]*`, max `48` chars, avoiding built-in subcommand names) and register it via `uirapia plugin trust`.
- **Request input (`stdin` + CLI args):** Uirapia forwards arguments after `--` as `argv` and writes one JSON envelope line to `stdin`:
  ```json
  {"protocol_version":"uirapia-plugin/v1","plugin":"aws-cspm","workspace_root":"/path/to/repo","args":["--region","us-east-1"]}
  ```
- **Output format (`stdout` / `stderr`):** Write **OASIS `SARIF 2.1.0`**, `{"findings": [...]}` JSON, or a bare JSON array `[...]` of Uirapia `Finding` objects to `stdout` (`<= 32 MiB`). Write logs or diagnostics strictly to `stderr` (`64 KiB` bounded retention; ANSI/BiDi/secrets scrubbed).
- **Exit codes & timeout:** Exit `0` (clean or findings emitted) or `1` with non-empty `stdout` (findings emitted); any other non-zero exit code (or exit `1` with empty `stdout`) surfaces as an engine error. Finish within `--timeout-secs` (default `120`s, enforced across output reading and exit).
- **Automatic post-processing:** Uirapia scrubs secrets and ANSI/BiDi controls across every finding field, applies workspace `.uirapia-baseline.json`, gates on `--fail-on`, and fences snippets inside `<untrusted_code_snippet>` when called via MCP `uirapia_run_plugin`.
