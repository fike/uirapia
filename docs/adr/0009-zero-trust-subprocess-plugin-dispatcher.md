<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR 0009: Zero-Trust Subprocess Plugin Dispatcher (`uirapia plugin`)

- **Status:** Accepted
- **Date:** 2026-12-10
- **Deciders:** Uirapia maintainers
- **License:** Apache-2.0

## Context

Per **ADR 0003**, Uirapia must keep its single binary compact (`< 20 MiB`), `#![forbid(unsafe_code)]`, and statically portable without bundling `100+ MiB` of heavy runtime dependencies such as cloud provider SDKs (`aws`, `gcp`, `azure`) or live Kubernetes `client-go` stacks.

At the same time, security teams need extensible live Cloud Security Posture Management (`CSPM`), cluster runtime auditors, and organization-specific compliance probes that participate natively in `--format sarif|json|text`, `--fail-on`, `--baseline` (`OpenVEX`), `uirapia merge`, and `uirapia mcp` workflows. Loading arbitrary repository binaries or searching working-directory `PATH` introduces severe arbitrary code execution (`RCE`) risks when scanning untrusted repositories.

## Considered Alternatives

1. **Embed Cloud/Cluster SDKs in Core Binary:** Violates the `< 20 MiB` compact footprint budget and slows down local developer and CI scans for users who never query live cloud APIs. Rejected.
2. **Dynamic Shared Library Plugins (`dlopen` / `.so` / `.dll` via `libloading`):** Requires `unsafe` FFI, suffers from unstable Rust ABIs across compiler upgrades, breaks static `musl` distribution, and exposes dynamic linker hijacking vectors. Rejected.
3. **Unverified `PATH` Subcommand Lookup (`git-<cmd>` / `cargo-<cmd>` style):** Vulnerable to malicious executables placed inside cloned workspaces or compromised user `PATH` entries. Rejected.
4. **Zero-Trust Verified Subprocess Plugin Dispatcher (`~/.uirapia/plugins` + Mandatory `SHA-256`):** Isolates plugins as independent binaries speaking `uirapia-plugin/v1` JSON over `stdin` and emitting `SARIF 2.1.0` or `Finding` JSON on `stdout`, loaded solely from a trusted user directory and cryptographically pinned by `SHA-256` before every spawn. Selected.

## Decision

1. **Strict Zero-Trust Confinement & Integrity Verification:**
   - Resolve plugins strictly from an explicit user-controlled directory: `--plugin-dir <DIR>`, `UIRAPIA_PLUGIN_DIR`, or `$HOME/.uirapia/plugins` (`$USERPROFILE/.uirapia/plugins`), rejecting relative workspace paths.
   - Pin trusted binaries in `<plugin_dir>/plugins.toml` (`name`, 64-hex `sha256`, optional `version`/`description`) via human-invoked `uirapia plugin trust <BIN> [--name <NAME>]`.
   - Before every `Command::spawn`: validate plugin identifier (`[a-z0-9][a-z0-9_-]*`, rejecting reserved CLI names), reject symlinks via `symlink_metadata`, confirm canonical path confinement inside canonical `plugin_dir`, and compute streaming `sha256_file_hex` (`64 KiB` buffer) to verify an exact match against `plugins.toml`. Never invoke `sh -c`.
2. **Bounded Process Lifecycle & Protocol (`uirapia-plugin/v1`):**
   - Pass request metadata JSON (`protocol_version`, `plugin`, `workspace_root`, `args`) on `stdin` alongside explicit `--` CLI arguments.
   - Read `stdout` (capped at `32 MiB`) and `stderr` (capped at `64 KiB`) on dedicated worker threads while enforcing a configurable wall-clock timeout (`DEFAULT_PLUGIN_TIMEOUT_SECS = 120`) and RAII child `kill()`/`wait()` on drop or timeout.
   - Parse plugin `stdout` as OASIS `SARIF 2.1.0` (`sarif_to_findings`), `{ "findings": [...] }`, or `[...]` JSON, and sanitize all fields via `sanitize_snippet` plus cross-engine `scrub_secrets`.
3. **CLI & MCP Boundary:**
   - Provide `uirapia plugin list|trust|verify|remove|run` in `uirapia-cli`.
   - Expose read-only `uirapia_list_plugins` and execution-only `uirapia_run_plugin` (on already-trusted plugins with `<untrusted_code_snippet>` boundary fencing) over `uirapia mcp`; **never** expose `trust` or `remove` over MCP.
   - Add **0** external dependencies to `Cargo.lock`, reusing `sha2`, `serde`, `serde_json`, `toml`, `uirapia-core`, `uirapia-sarif`, and `uirapia-secrets`.

## Security & Supply-Chain Consequences

- **Supply Chain (`Cargo.lock`):** Zero new external crates (`#![forbid(unsafe_code)]` preserved).
- **Threat Model (`docs/security/threat-model.md`):** Untrusted repository contents can never register, substitute, symlink, or trigger unpinned plugin executables; tampered plugins fail deterministically with non-zero exit codes before execution; plugin outputs cannot leak raw secrets or ANSI/BiDi sequences to terminals or MCP clients.
