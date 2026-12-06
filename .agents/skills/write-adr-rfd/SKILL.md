---
name: write-adr-rfd
description: "Creates or updates an Oxide-style Architecture Decision Record (ADR/RFD) in docs/adr/. Use before adding crates, heavy dependencies, public API changes, or protocol modifications."
license: Apache-2.0
---

# Write an Architecture Decision Record (ADR / RFD)

Follow this procedure before implementing structural changes in Uirapia.

## Steps

1. List existing records in `docs/adr/` to choose the next 4-digit sequence number (`NNNN-short-kebab-title.md`).
2. Copy the structure from [adr-template.md](./assets/adr-template.md).
3. Document:
   - **Context & Problem Statement:** Concrete constraints, benchmarks, or threat vectors motivating the change.
   - **Considered Alternatives:** At least two alternatives and why rejected options fell short.
   - **Decision:** Exact crate boundaries, public types, and dependency impact.
   - **Security & Supply-Chain Consequences:** Impact on `deny.toml` (Apache-2.0 compatibility) and `docs/security/threat-model.md`.
4. Validate formatting and links, and reference the ADR path in commit/PR descriptions.
