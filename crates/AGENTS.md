# Rust Engineering Rules (`crates/`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

- **Type-Driven Design:** Make illegal states unrepresentable (`NonZeroUsize` for 1-based line/column coordinates, validated newtypes such as `CweId` rather than raw integers/strings).
- **Visibility Discipline:** Default to module-private or `pub(crate)`. Expose `pub` items only when required by cross-crate contracts (`cargo-semver-checks` enforced).
- **Defensive Parsing:** Never assume trailing newlines, valid UTF-8, or minimum file sizes (`0..=3` byte files, UTF-16 BOMs, ELF/PE/Mach-O binaries, and symlink loops must degrade gracefully without panicking).
- **UNIX Stream Hygiene (`uirapia-cli`):** Emit structured data (JSON/SARIF/CycloneDX/OpenVEX) strictly to `stdout`; emit diagnostics, progress, and human warnings to `stderr`. Honor `NO_COLOR` and non-TTY pipes.
- **Testing Rigor:** Pair unit tests with property tests (`proptest`), snapshot tests (`insta`), and mutation survival checks (`cargo-mutants`) on core matching, fingerprinting, and deduplication logic.
