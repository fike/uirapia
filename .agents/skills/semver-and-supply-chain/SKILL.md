---
name: semver-and-supply-chain
description: "Audits dependency licenses (Apache-2.0 policy in deny.toml), advisories, SemVer API compatibility, and SLSA release readiness. Use when adding dependencies or preparing releases."
license: Apache-2.0
---

# SemVer Stability & Supply-Chain Governance

## Steps

1. Before adding any crate to `Cargo.toml`, check:
   - Is it strictly necessary, maintained, and free of copyleft (`GPL`/`AGPL`/`LGPL`) or source-available (`SSPL`/`Elastic-2.0`/`BSL`) licenses?
   - Does it satisfy the allowlist in `deny.toml`?
2. Run `cargo xtask verify` (which runs `cargo deny check` when available, SPDX header checks, Clippy `-D warnings`, and workspace tests).
3. For library crate API edits on published versions, check SemVer compatibility (`cargo semver-checks` when installed) and prefer `pub(crate)` visibility by default.
4. Update `NOTICE` whenever incorporating third-party Apache-2.0 test fixtures or notices.
5. Before cutting any release tag, complete the Pre-Release Readiness Checklist in `docs/reference/releases.md` and pass `cargo xtask release-check --tag vX.Y.Z` (which enforces `fuzz/Cargo.toml` compilation + MSRV parity, SemVer progression, and invokes `cargo semver-checks` & `cargo +nightly fuzz` smoke passes when installed).
