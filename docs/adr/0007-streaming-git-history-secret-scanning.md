<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR 0007: Streaming Git History Secret Scanning (`--git-history`)

- **Status:** Accepted
- **Date:** 2026-12-09
- **Deciders:** Uirapia maintainers
- **License:** Apache-2.0

## Context

Secrets committed into a repository and subsequently deleted in a follow-up commit remain recoverable in Git history (`git log`, branches, and PR multi-commit ranges) until history is rewritten. Scanning only the checked-out working tree misses these historical leaks.

Uirapia must add native `.git` commit history secret scanning (`--git-history` and `--max-commits <N>`) while upholding its core architectural invariants:
- Compact single binary (`< 20 MiB`) with `#![forbid(unsafe_code)]` and strict Apache-2.0 dependency hygiene (`deny.toml`).
- Bounded, near-`O(1)` streaming heap memory on large repositories (such as PostgreSQL, Kubernetes, and the Linux kernel), avoiding whole-diff buffering or in-memory repository object caches.
- Defense against hostile repositories (malicious `.git/config` hooks/helpers, path traversal, oversized minified lines, zero-commit repositories, and zombie child processes).

## Decision

1. **Zero-New-Dependency Streaming Subprocess Architecture:**
   Implement `scan_git_history` inside `crates/uirapia-secrets/src/git_history.rs` by spawning `git` directly via `std::process::Command` with explicit argument arrays (zero shell interpolation), streaming `ChildStdout` line-by-line through a bounded `64 KiB` `BufReader` while concurrently draining `ChildStderr` on a dedicated reader thread (`uirapia-git-stderr`, retaining up to `MAX_STDERR_BYTES = 8 KiB` while draining to EOF so `git` never deadlocks on full OS pipe buffers).

2. **Hostile-Repository & Process Hardening:**
   - Pin configuration flags and prefix/network controls on every Git invocation: `--no-pager --literal-pathspecs`, `-c core.quotepath=false`, `-c core.fsmonitor=false`, `-c diff.external=`, `-c diff.mnemonicPrefix=false`, `-c diff.noprefix=false`, `-c diff.submodule=short`, `-c diff.suppressBlankEmpty=false`, `-c log.showSignature=false`, `-c gpg.program=false`, `-c core.attributesFile=`, `-c log.mailmap=false`, `-c protocol.allow=never`, `-c core.sshCommand=false`, `-c credential.helper=`, and pass `--cc --no-color --no-ext-diff --no-textconv --no-show-signature --relative --src-prefix=a/ --dst-prefix=b/ -U0 --format=%x1e%H%x1f%cs`.
   - Set `LC_ALL=C`, `LC_MESSAGES=C`, `GIT_NO_LAZY_FETCH=1`, `GIT_TERMINAL_PROMPT=0`, and scrub inherited repo/hook/transport env overrides (`GIT_DIR`, `GIT_WORK_TREE`, `GIT_COMMON_DIR`, `GIT_INDEX_FILE`, `GIT_OBJECT_DIRECTORY`, `GIT_ALTERNATE_OBJECT_DIRECTORIES`, `GIT_NAMESPACE`, `GIT_EXTERNAL_DIFF`, `GIT_DIFF_OPTS`, `GIT_PAGER`, `GIT_SSH`, `GIT_SSH_COMMAND`, `GIT_ASKPASS`, `SSH_ASKPASS`).
   - Validate optional revision selectors (`--diff <REF>`) via `validate_git_ref` (reject empty strings, leading `-`, NUL, and control characters) and always separate arguments with `--`.
   - Unquote C-escaped Git diff targets (`"b/..."` with `\t`, `\n`, `\"`, `\\`, and octal `\NNN` sequences) before stripping `b/`, reject `/dev/null`, NUL bytes, and `..`/root traversal components, and filter through `uirapia_core::is_path_excluded` so ignored prefixes never emit findings.
   - Parse both single-parent (`@@ ... @@`) and combined merge-commit (`--cc` / `diff --cc` / `diff --combined`, `@@@ ... @@@`) hunks so secrets introduced during merge conflict resolution are detected with accurate line numbers without duplicating parent-branch findings.
   - Always terminate and reap the child process (`child.kill()` + `child.wait()`) on early exit or drop.
   - Treat unborn/0-commit repositories cleanly as `0` commits scanned and `0` findings.

3. **O(1) Memory Bounds & Detection Reuse:**
   - Bound single-line reads at `MAX_DIFF_LINE_BYTES = 65_536` (`64 KiB`), draining remainder bytes up to `\n` without allocating unbounded buffers.
   - Accumulate added lines (`+...`) into a reusable `hunk_buf` flushed at `MAX_HUNK_BYTES = 262_144` (`256 KiB`), retaining a 1-line overlap when flushing mid-hunk so two-line PEM private key blocks (`UIRAPIA-SEC-003`) are never missed across chunk boundaries.
   - Dispatch `collect_secret_hits` using the shared `AhoCorasick` + bounded DFA `Regex` engine (`UIRAPIA-SEC-001`..`004`), deduplicate repeated occurrences of the exact same secret per `(rule_id, rel_path, commit_hash)` (or globally across history via SHA-256 hash), and redact every finding via `redact_secret` and `sanitize_snippet`.

4. **CLI & MCP Integration:**
   - Add `--git-history` and `--max-commits <N>` (default `500`; `0` = unlimited) to `uirapia scan` and `uirapia_scan` MCP tool.
   - When combined with `--diff <REF>`, scope history traversal to `<REF>..HEAD` so PR pipelines audit every intermediate commit in a single pass.

## Alternatives Considered

- **`git2` (`libgit2` FFI):** Introduces native C dependencies, `unsafe` bindings, and cross-compilation friction across static Linux targets, violating `#![forbid(unsafe_code)]` minimalism.
- **`gix` (`gitoxide`):** Pulls ~95 additional crates into `Cargo.lock` and expands binary size and compile time when a hardened read-only stream over `git log -p -U0` achieves zero new crates.
- **Buffering `Command::output()`:** Materializes multi-gigabyte patch text in heap memory on large monorepos, spiking RSS and violating Uirapia's bounded memory guarantees.

## Consequences

- **Positive:** Zero new dependencies in `Cargo.lock`, constant streaming memory footprint regardless of repository depth, reuse of all `UIRAPIA-SEC-001..004` heuristics and redaction guarantees, and seamless PR multi-commit coverage.
- **Negative / Trade-off:** Assumes a `git` executable is present in `PATH` when `--git-history` is enabled (matching existing `--diff` behavior); if absent or outside a Git work tree, returns a structured error without altering working-tree scan correctness.
