# Rust Engineering Rules (`crates/`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

- **Type-Driven Design:** Make illegal states unrepresentable (`NonZeroUsize` for 1-based line/column coordinates, validated newtypes such as `CweId` rather than raw integers/strings).
- **Visibility Discipline:** Default to module-private or `pub(crate)`. Expose `pub` items only when required by cross-crate contracts (`cargo-semver-checks` enforced).
- **Defensive Parsing:** Never assume trailing newlines, valid UTF-8, or minimum file sizes (`0..=3` byte files, UTF-16 BOMs, ELF/PE/Mach-O binaries, and symlink loops must degrade gracefully without panicking).
- **UNIX Stream Hygiene (`uirapia-cli`):** Emit structured data (JSON/SARIF/CycloneDX/OpenVEX) strictly to `stdout`; emit diagnostics, progress, and human warnings to `stderr`. Honor `NO_COLOR` and non-TTY pipes.
- **Testing Rigor (Red→Green & 4-Layer Regression Matrix):**
  - **Red→Green Bug-Fix Discipline:** Reproduce every bug with a minimal failing test before applying the fix.
  - **4-Layer Regression Evaluation** (see `.agents/skills/mutation-proptest-fuzz/SKILL.md`): evaluate `(1)` deterministic unit/E2E tests (`cli_smoke.rs`), `(2)` `proptest` invariants (parsers, version intervals, UTF-8/UTF-16 indices, fingerprints, JSONC line counts), `(3)` paired `safe`/`unsafe` fixtures under `testdata/corpus/` (`0` FP) for rule FP/FN fixes, and `(4)` `fuzz/fuzz_targets/` + `cargo-mutants` survival checks on untrusted input boundaries, matching, fingerprinting, VEX suppression, and deduplication logic.
  - **Host-Isolated Tests:** Ephemeral Git, config, and filesystem tests must explicitly isolate from host `~/.gitconfig`, global hooks, and ambient environment variables (never rely on user signing or global config).
