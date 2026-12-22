# Rust Engineering Rules (`crates/`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

- **Type-Driven Design:** Make illegal states unrepresentable (`NonZeroUsize` for 1-based line/column coordinates, validated newtypes such as `CweId` rather than raw integers/strings).
- **Visibility Discipline:** Default to module-private or `pub(crate)`. Expose `pub` items only when required by cross-crate contracts (`cargo-semver-checks` enforced).
- **Defensive Parsing:** Never assume trailing newlines, valid UTF-8, or minimum file sizes (`0..=3` byte files, UTF-16 BOMs, ELF/PE/Mach-O binaries, and symlink loops must degrade gracefully without panicking).
- **Bounded I/O & No-Symlink Atomicity (`#244`):** Use `uirapia-core` bounded regular-file readers and `create_dir_all_no_symlink` / `safe_write_file_atomic_no_symlink` for workspace or user-configured paths; never call raw `fs::read_to_string`/`fs::write` on untrusted paths.
- **Zero Plaintext Secret Leakage (`#241`):** Route cross-engine findings/snippets through `uirapia-core` secret scrubbing; never interpolate raw secret values into error messages, snippets, or test assertion failure strings.
- **Lock & Concurrency Hygiene (`#251`, `#279`):** Never hold a `MutexGuard` across disk/network I/O or Tree-sitter query compilation; always drop `MutexGuard` before calling `Condvar::notify_one`.
- **Binary Size & Hot-Path Discipline (`#239`):** Preserve the `< 20 MiB` release binary budget (`18.5 MiB` warning threshold); prefer `regex::bytes` ASCII automata where Unicode classes are unnecessary, avoid per-file heap allocations on dispatch hot paths, and respect `[profile.release]` hybrid `opt-level` settings.
- **Structural Refactors & API Evolution:** Consult `.agents/skills/rust-refactor-and-api-evolution/SKILL.md` for pure preparatory refactors, monolith modularization, `#[non_exhaustive]` contract evolution, and zero-dependency typed errors.
- **UNIX Stream Hygiene (`uirapia-cli`):** Emit structured data (JSON/SARIF/CycloneDX/OpenVEX) strictly to `stdout`; emit diagnostics, progress, and human warnings to `stderr`. Honor `NO_COLOR` and non-TTY pipes.
- **Testing Rigor (Red→Green & 4-Layer Regression Matrix):**
  - **Red→Green Bug-Fix Discipline:** Reproduce every bug with a minimal failing test before applying the fix.
  - **4-Layer Regression Evaluation** (see `.agents/skills/mutation-proptest-fuzz/SKILL.md`): evaluate `(1)` deterministic unit/E2E tests (`cli_smoke.rs`), `(2)` `proptest` invariants (parsers, version intervals, UTF-8/UTF-16 indices, fingerprints, JSONC line counts), `(3)` paired `safe`/`unsafe` fixtures under `testdata/corpus/` (`0` FP) for rule FP/FN fixes, and `(4)` `fuzz/fuzz_targets/` + `cargo-mutants` survival checks on untrusted input boundaries, matching, fingerprinting, VEX suppression, and deduplication logic.
  - **Host-Isolated Tests:** Ephemeral Git, config, and filesystem tests must explicitly isolate from host `~/.gitconfig`, global hooks, and ambient environment variables (never rely on user signing or global config).
