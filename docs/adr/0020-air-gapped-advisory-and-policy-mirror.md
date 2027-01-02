# ADR 0020: Air-Gapped Advisory and Policy Mirror Evaluation

<!-- SPDX-License-Identifier: Apache-2.0 -->

- **Status:** Accepted
- **Date:** 2027-01-02
- **License:** Apache-2.0

## Context

Large CI/Kubernetes fleets and strictly air-gapped environments (financial, defense, and regulated infrastructure) encounter two operational constraints when every ephemeral runner runs `uirapia advisories sync` independently:

1. **Upstream rate limits and redundant egress:** Hundreds of concurrent runners repeatedly querying `OSV.dev`, `FIRST.org` `EPSS`, `CISA KEV`, and `CISA Vulnrichment` waste bandwidth, increase CI tail latency, and risk upstream HTTP `429` throttling.
2. **Strict outbound network isolation:** Air-gapped networks forbid direct egress from scan runners to external HTTPS advisory feeds while still requiring auditable, fresh advisory caches and org-wide `OpenVEX` / `CSAF 2.0` policy bundles.

At the same time, Uirapia must uphold three non-negotiable architectural invariants:

- Core `uirapia` CLI release binary strictly **under `20 MiB`** (`17.81 MiB` on current `main` with zero server/DB bloat).
- **`uirapia scan` remains 100% offline by default** and never contacts external registries, upstream feeds, or mirrors automatically.
- **Zero private-package leakage** during advisory sync, preserving the 3-state provenance lattice and policy rules established in [ADR 0019](./0019-cross-ecosystem-osv-sync-privacy-policy.md).

## Considered Alternatives

1. **Option A — Static Git, OCI, or S3-Compatible Artifact Mirror (Zero Custom Server):**
   A single scheduled egress-allowed job runs `uirapia advisories sync`, verifies/signs `.uirapia-advisories.json` (plus optional org `OpenVEX` / `CSAF 2.0` bundles and `uirapia.toml` policy packs) using `SHA-256` checksums and Cosign / Sigstore signatures, and publishes them as static artifacts to an internal OCI registry, Git repository, or S3-compatible bucket. Ephemeral runners pull the verified artifacts locally and execute `uirapia scan --advisory-db <FILE> --vex <DIR> --require-fresh-advisories`.
   - *Pros:* `0` bytes added to core CLI, zero custom daemon to operate or patch, zero PostgreSQL/Redis state, natural RBAC/audit logging via existing artifact stores, immediate availability in `v0.5.0`.
   - *Cons:* Each runner fetches a full advisory snapshot rather than per-ecosystem or per-commit deltas; operators maintain the scheduled publisher job and artifact retention policy.

2. **Option B — Optional Stateless `uirapia-mirror` Companion Binary (Lean Trivy-Server Model):**
   A strictly separate, optional companion binary — housed in a non-default workspace crate or companion repository (**`0` bytes added to the core `< 20 MiB` `uirapia` CLI**), with zero PostgreSQL and zero microservice sprawl — periodically pre-indexes `OSV.dev`, `FIRST.org` `EPSS`, `CISA KEV`, and `CISA Vulnrichment` onto immutable local snapshots and serves signed advisory deltas and policy/VEX bundles over HTTPS/mTLS to a future `uirapia advisories sync --mirror-url <URL>`.
   - *Pros:* Serves compact deltas and centralizes rate-limiting/caching across thousands of ephemeral runners without exposing raw upstream internet access.
   - *Cons:* Introduces a long-running network service requiring TLS/mTLS rotation, availability monitoring, hardening, and CVE patching. Premature to build and maintain before fleets demonstrate real bandwidth/delta bottlenecks beyond Option A.

3. **Option C — Embedded HTTP Server Inside Core `uirapia` Binary (`uirapia server`):**
   Embed the mirror/cache HTTP server directly inside the `uirapia` CLI executable.
   - *Pros:* Single binary distribution for both CLI and server roles.
   - *Cons:* **Rejected.** Adds HTTP server dependencies (`hyper`/`axum`/`tokio`-class stacks), expands the CLI binary budget past or dangerously close to `20 MiB`, widens the attack surface of every developer laptop and CI runner, and breaks Uirapia's single-pass offline CLI design.

## Decision

- **Adopt Option A (Static Git / OCI / S3-Compatible Mirror) as the supported default for `v0.5.0`** with zero new crates, zero new dependencies, and `0` bytes added to the core `uirapia` CLI binary.
- **Defer Option B (`uirapia-mirror` companion binary) to post-`v0.5.0` / `v0.6.0`**, triggered only when operators report concrete fleet-scale evidence that Option A's static bundle size or publish cadence causes measurable CI bottlenecks (for example, multi-hundred-runner fleets exceeding artifact cache bandwidth or requiring sub-hourly delta updates).
- **Reject Option C** permanently to protect the `< 20 MiB` binary ceiling and minimal CLI attack surface.

### Air-Gapped Operator Workflow (Option A — Available Today)

```bash
# 1. Egress-allowed staging runner builds and signs the advisory bundle
uirapia advisories sync ./fleet-lockfiles --output .uirapia-advisories.json
sha256sum .uirapia-advisories.json > .uirapia-advisories.json.sha256
cosign sign-blob --yes --output-signature advisories.sig \
  --output-certificate advisories.crt .uirapia-advisories.json

# 2. Publish bundle + checksum + signature + org VEX/CSAF policy to internal OCI/S3/Git mirror
#    (uses organization's existing artifact transport and RBAC)

# 3. Air-gapped CI runner verifies signatures before scanning strictly offline
sha256sum -c .uirapia-advisories.json.sha256
cosign verify-blob --signature advisories.sig --certificate advisories.crt \
  --certificate-identity-regexp '<ALLOWED_ISSUER_IDENTITY>' \
  --certificate-oidc-issuer '<ALLOWED_OIDC_ISSUER>' \
  .uirapia-advisories.json
uirapia scan . \
  --advisory-db .uirapia-advisories.json \
  --vex ./org-vex-policy \
  --require-fresh-advisories \
  --fail-on high
```

### Future Verification Contract for `uirapia advisories sync --mirror-url <URL>` (Option B)

Any future implementation of Option B and `--mirror-url` must satisfy all of the following invariants before shipping:

1. **Transport & URI Hardening (reusing `#245` controls):**
   - Enforce HTTPS-only or mTLS via `rustls` (no plaintext HTTP except explicit loopback `localhost`/`127.0.0.1`/`[::1]` in local tests).
   - Validate `--mirror-url` with `ureq::http::Uri`, rejecting userinfo (`user:pass@`), fragments, and control characters.
   - Enforce `.https_only(true)` and `.max_redirects(0)` with explicit fail-closed rejection of HTTP `3xx` redirects (exit `3` / network failure) and invalid URLs (exit `2`).
2. **Cryptographic Integrity & Anti-Rollback Freshness:**
   - Every mirror response must reference a signed manifest declaring `SHA-256` digests for every advisory/policy payload (verified via Cosign / Sigstore or pinned operator public key).
   - Include a monotonic `generation` integer and `published_at` RFC 3339 timestamp inside the signed manifest; clients reject downgraded generations, expired bundles, or future `published_at` skew exceeding `300s` so a compromised mirror cannot silently drop CVEs or replay stale catalogs.
3. **Strict Resource Bounds (aligned with [threat-model.md](../security/threat-model.md)):**
   - Cumulative sync payload cap `<= 32 MiB`.
   - Compact index / compressed feed cap `<= 16 MiB` with `100:1` gzip expansion ratio cap after the `256 KiB` floor.
   - Bounded server concurrency, zero external database (immutable flat files/snapshots), and atomic swap on snapshot refresh.
4. **Privacy & Offline-by-Default Parity:**
   - Fully honor [ADR 0019](./0019-cross-ecosystem-osv-sync-privacy-policy.md): 3-state provenance lattice, `[advisories].exclude_packages`, `only_verified_public`, `--dry-run`, and count-only `stderr` skip reporting (never leaking private package names or custom `/etc/os-release` `ID=` values to the mirror).
   - `uirapia scan` **never** contacts `--mirror-url` automatically; network interaction remains isolated inside explicit `uirapia advisories sync` invocations.
5. **Core Binary Budget:**
   - Mirror server code lives outside the default `uirapia` CLI build graph (`0` bytes added to core binary).

## Consequences

- **Positive:**
  - Gives regulated and air-gapped teams a verified, zero-daemon operational path immediately in `v0.5.0`.
  - Prevents premature operational bloat (no database, no extra container fleet, no core binary growth).
  - Locks down the security, anti-rollback, and privacy contract upfront so any future `uirapia-mirror` companion crate cannot weaken Uirapia's trust model.
- **Trade-offs / Risks:**
  - Fleets using Option A distribute full `.uirapia-advisories.json` snapshots rather than incremental deltas until Option B is justified.
  - Operators must manage the staging publisher job's signing identity and signature-verification policy until native mirror verification ships.
- **Security & License Impact:**
  - **Dependencies & `deny.toml`:** `0` new dependencies added; Apache-2.0 supply-chain policy remains unchanged.
  - **Core binary impact:** Strictly `0` bytes added to `uirapia`.
  - **STRIDE Threat Assessment:**

| STRIDE Dimension | Mirror Threat Vector | Mitigation (Option A & Future Option B Contract) |
| :--- | :--- | :--- |
| **Spoofing** | Rogue internal mirror or DNS/proxy hijack impersonating the advisory feed. | HTTPS/mTLS (`rustls`), `ureq::http::Uri` validation, `.max_redirects(0)`, and Cosign / pinned-key manifest verification. |
| **Tampering** | Compromised mirror silently dropping CVEs, downgrading severities, or replaying stale bundles. | Signed manifest with `SHA-256` digests, monotonic `generation` + `published_at` anti-rollback checks (`<= 300s` future skew), and `--require-fresh-advisories`. |
| **Repudiation** | Silent fallback to stale or unverified caches without CI signal. | Explicit non-zero exit codes (`2` on validation/signature/freshness failure, `3` on network/3xx error) and `uirapia advisories status` telemetry. |
| **Information Disclosure** | Leaking private package names, corporate scopes, or internal distro IDs to mirror access logs. | Strict [ADR 0019](./0019-cross-ecosystem-osv-sync-privacy-policy.md) 3-state provenance lattice, `exclude_packages`, `--dry-run`, and count-only `stderr` reporting. |
| **Denial of Service** | Oversized mirror payload, gzip bomb, or unbounded request fan-out exhausting runner RAM/CPU. | `<= 32 MiB` sync budget, `<= 16 MiB` index/feed cap, `100:1` gzip cap after `256 KiB` floor, bounded concurrency, and stateless flat-file snapshots. |
| **Elevation of Privilege** | Malicious advisory/VEX metadata injecting terminal ANSI/BiDi sequences or overriding local policy. | Existing terminal/MCP sanitization, `#[serde(deny_unknown_fields)]` schemas, and `--ignore-vendor-vex` precedence controls. |
