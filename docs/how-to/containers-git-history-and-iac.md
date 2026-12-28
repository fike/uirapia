# How-To: Containers (`uirapia image`), Git History Secrets & Cloud IaC

<!-- SPDX-License-Identifier: Apache-2.0 -->

This guide covers scanning OCI/Docker container archives without a Docker daemon, auditing Kubernetes/Helm and Terraform/OpenTofu manifests, and sweeping `.git` commit history for deleted secrets.

> **New to zero-Docker OCI tarball inspection or `.wh.*` whiteout folding?** Read [Zero-Docker Streaming OCI Inspection](../explanation/appsec-concepts-and-glossary.md#31-zero-docker-streaming-oci-inspection-uirapia-image).

---

## 1. Zero-Docker Container Image Inspection (`uirapia image`)

Uirapia inspects container images **100% offline, with zero Docker daemon and zero disk extraction** (`ADR 0008`). It streams `.tar`, `.tar.gz`, or `.tar.zst` archives exported by `docker save`, `podman save`, or `skopeo` through bounded RAM, folding OCI overlay whiteouts (`.wh.*`) while checking:
- **OS Packages:** `apk` (`Alpine` / `Wolfi`) and `dpkg` (`Debian` / `Ubuntu` / Distroless) databases.
- **Container App Dependencies:** Python `.dist-info/METADATA`, Node `node_modules/*/package.json`, and all 16 supported lockfile formats.
- **Multi-Layer Deleted Secrets:** Credentials added in an earlier `Dockerfile` layer and `rm`-ed in a later layer.
- **Image Runtime & Build Posture (`UIRAPIA-IMG-001..003`):** Root `User`, hardcoded secrets in `config.Env` or `history[].created_by`, exposed admin ports (`22`/`23`/`2375`), `LD_PRELOAD`, and `curl|sh` build steps.

### Export & Scan an Image Archive

```bash
# Export an image to a compressed OCI tarball (works with docker save or podman save)
docker save alpine:3.20 | zstd -1 -o alpine.tar.zst

# 1. Scan offline (supports --format text|json|sarif|cyclonedx|openvex, --fail-on, --fail-on-ssvc, --baseline, --vex, --ignore-vendor-vex, --advisory-db, --no-chains, --no-aibom, --output)
uirapia image alpine.tar.zst --fail-on high

# 2. Gate CI on SSVC v2.1 urgency (act | attend | track-star) and opt out of attack chains if needed
uirapia image alpine.tar.zst --fail-on-ssvc act --no-chains

# 3. Optional: sync live OSV.dev + EPSS + CISA KEV + CISA Vulnrichment SSVC advisories for packages inside the image
uirapia advisories sync --image alpine.tar.zst
uirapia image alpine.tar.zst --advisory-db .uirapia-advisories.json --format sarif -o alpine.sarif

# 4. Apply repeatable OASIS CSAF 2.0 / OpenVEX / CycloneDX VEX overlays (or add --ignore-vendor-vex for strict fail-closed validation)
uirapia image alpine.tar.zst --vex vendor-vex/ --baseline .uirapia-baseline.json --format sarif -o alpine-vex.sarif

# 5. Emit a combined OS + app CycloneDX 1.6 SBOM/AIBOM with OmniBOR (gitoid:blob:sha256) hashes
#    (pass --no-aibom to omit AI/ML SDK tags; --with-vex accepts --vex, --ignore-vendor-vex, --baseline, and --advisory-db)
uirapia sbom --image alpine.tar.zst --format cyclonedx --with-vex --output alpine.cdx.json
uirapia sbom --image alpine.tar.zst --no-aibom --output alpine-sbom-only.cdx.json
```

### Container Gating, VEX & AIBOM Behavior

- **Severity & SSVC Gating:** When `--fail-on` is omitted, `uirapia image` reads `[scan].fail_on` from the archive directory's or current working directory's `uirapia.toml` if present, defaulting to `high`; an explicit `--fail-on <SEVERITY>` overrides configuration. Passing `--fail-on-ssvc <act|attend|track-star>` gates exit code `1` on deterministic `SSVC v2.1` urgency (alone when `--fail-on` is omitted, or OR-ed when combined with an explicit `--fail-on`).
- **Multi-Source VEX & Attack Chains:** Repeatable `--vex <FILE_OR_DIR>` overlays follow the same precedence ladder as `uirapia scan` (`local_openvex` > `vendor_csaf` > `external_openvex`), while `--ignore-vendor-vex` validates every feed fail-closed without suppressing vendor claims. Single-workload attack-chain correlation (`UIRAPIA-CHAIN-001..005`) runs by default; pass `--no-chains` to disable it.
- **`CycloneDX 1.6` SBOM/AIBOM & `OmniBOR`:** Both `uirapia image --format cyclonedx` and `uirapia sbom --image` include `SHA-256` and `OmniBOR` (`gitoid:blob:sha256`) hashes plus AI/ML SDK category tags by default; pass `--no-aibom` to omit AI/ML SDK category tags from CycloneDX output.

---

## 2. Streaming `.git` Commit History Secret Scanning (`--git-history`)

Deleting a leaked key in a follow-up commit leaves it exposed in Git history. Uirapia streams `git log -p -U0` directly in bounded buffers (`64 KiB` lines / `256 KiB` hunks with 1-line overlap, zero temp files, hardened against malicious `.git/config` hooks per `ADR 0007`):

```bash
# Scan working tree + last 500 commits (default limit; `--git-history` implies `always`)
uirapia scan . --git-history

# Gracefully scan commit history when `.git` exists, or skip cleanly in `.git`-less CAS sandboxes
uirapia scan . --git-history=auto

# Audit every commit inside a pull request range (`origin/main..HEAD`)
uirapia scan . --diff origin/main --git-history --max-commits 0

# Full-repository historical secret sweep (all commits from initial commit)
uirapia scan . --git-history --max-commits 0 --fail-on high
```

You can also configure a default mode (`never` | `auto` | `always`) and commit cap in `uirapia.toml`:

```toml
[scan]
git_history = "auto"
max_history_commits = 500
```

When using an AI coding agent over `uirapia mcp`, pass `{"path": ".", "diff": "origin/main", "git_history": "auto", "max_commits": 0}` (or `"git_history": true`) to `uirapia_scan`.

> **Note (CLI/TOML vs. MCP boolean default):** Bare CLI `--git-history` and `uirapia.toml` `git_history = true` map to `"always"` (failing closed with exit `2` if `.git` is absent). Over `uirapia mcp`, `"git_history": true` maps to `"auto"` so AI agents working inside `.git`-less sandboxes complete file scans cleanly. Pass an explicit `"never"`, `"auto"`, or `"always"` string when you want identical behavior across every interface.

---

## 3. Cloud & Container IaC Auditing (Kubernetes, Helm & Terraform/OpenTofu)

Every `uirapia scan .` automatically runs Uirapia's zero-allocation IaC state machines (`ADR 0005`) with **no external `OPA/Rego` or `helm` binary required**:

- **Kubernetes & Helm YAML (`UIRAPIA-K8S-001..005`):**
  - `K8S-001`: `privileged: true` or dangerous Linux capabilities (`SYS_ADMIN`, `ALL`, `NET_ADMIN`, `SYS_PTRACE`, `SYS_MODULE`).
  - `K8S-002`: `hostNetwork` / `hostPID` / `hostIPC` or sensitive `hostPath` mounts (`/`, `/etc`, `/proc`, container sockets).
  - `K8S-003`: `runAsUser: 0`, `runAsNonRoot: false`, or `allowPrivilegeEscalation: true`.
  - `K8S-004`: RBAC `Role` / `ClusterRole` wildcard `*` verbs/resources, wildcard `secrets` access, or `escalate`/`bind`/`impersonate`.
  - `K8S-005`: Unpinned `:latest` or tagless container images (automatically ignores dynamic Helm template expressions).
- **Terraform & OpenTofu (`.tf`, `.tofu`, `.tf.json`, `.tofu.json` — `UIRAPIA-TF-001..005`):**
  - `TF-001`: AWS/GCP/Azure security groups or firewalls opening all ports or admin/DB ports to `0.0.0.0/0` or `::/0`.
  - `TF-002`: Public S3 buckets/ACLs, GCS `allUsers`, Azure Storage, or public RDS instances.
  - `TF-003`: Disabled or omitted encryption at rest on RDS, EBS/EFS, Azure Disk/Storage, or Cloud SQL.
  - `TF-004`: Wildcard IAM policies (`Action: "*"` on `Resource: "*"`) or GCP `roles/owner`.
  - `TF-005`: Plaintext HTTP load-balancer listeners (without HTTPS redirect) or legacy TLS 1.0/1.1 policies.
- **Dockerfiles (`UIRAPIA-DOCKER-001..002`), GitHub Actions (`UIRAPIA-GHA-001..002`), and Sumex CI Pipelines (`.sumex/*.ts` — `UIRAPIA-SUMEX-001..004`):**
  - Audited automatically in the same single pass (`SUMEX-001` shell escapes, `SUMEX-002` exposed tokens/`*` allowlists on PR/warm steps, `SUMEX-003` traversal/`cache_policy: "disabled"`, `SUMEX-004` unbounded resources or prompt-injection/`BiDi` rubrics).

```bash
# Scan an infra directory and emit SARIF for CI
uirapia scan ./infra --format sarif --fail-on medium > infra.sarif
```

See the complete [Built-in Detection Rules Catalog](../reference/rules.md#4-iac-cicd-cloud--agentic-security-uirapia-iac--24-rules) for `CWE` mappings and severities.
