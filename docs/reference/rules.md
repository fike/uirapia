# Built-in Detection Rules Catalog (72 Rules)

<!-- SPDX-License-Identifier: Apache-2.0 -->

Run `uirapia rules` (with optional `--engine <sast|secrets|sca|iac>`, `--severity <info|low|medium|high|critical>`, `--language <LANG>`, or `--format json`), or inspect a single rule with `uirapia rules explain <RULE_ID>`, to browse all `72` built-in rules (`39` in `v0.1.0`, `10` Kubernetes/Helm/Terraform IaC rules in [ADR 0005](../adr/0005-zero-alloc-k8s-helm-terraform-iac.md), `3` OCI Container Image posture rules in [ADR 0008](../adr/0008-streaming-oci-container-image-inspection.md), `4` Sumex pipeline security rules, `2` Rust TLS & cryptography rules, `3` GitHub Actions hardening rules, `2` Dockerfile hardening rules, `3` OWASP LLM 2025 / ML deserialization SAST rules, and `6` cross-language TLS-bypass & weak-hash SAST rules). To add organization-specific `Tree-sitter` YAML SAST rules, see [Custom YAML SAST Rules & Zero-Trust Plugins](../how-to/custom-rules-and-plugins.md).

> **New to reading rule tables?** **Default Severity** (`info`..`critical`) estimates impact if exploited, while **Primary CWE** labels the standard MITRE weakness category (see [Essential AppSec Terms](../explanation/appsec-concepts-and-glossary.md#03-essential-appsec-terms-you-will-see-in-scan-output)). Run `uirapia rules explain <RULE_ID>` offline for remediation steps, or follow the [Reading & Fixing Findings Tutorial](../tutorials/reading-and-fixing-findings.md).

## 1. Structural SAST (`uirapia-sast` — 38 Rules)

| Rule ID | Ecosystem | Default Severity | Primary CWE | Summary |
| :--- | :--- | :--- | :--- | :--- |
| `UIRAPIA-PY-001` | Python | `high` | `CWE-78` | `subprocess.{call,run,Popen,check_output,check_call}` invoked with `shell=True` (`high` on dynamic input, `medium` on static commands). |
| `UIRAPIA-PY-002` | Python | `high` | `CWE-89` | SQL query constructed dynamically inside `.execute()` / `.executemany()`. |
| `UIRAPIA-PY-003` | Python | `high` | `CWE-95` / `CWE-502` | Unsafe code evaluation or deserialization (`eval`, `exec`, `pickle`, `yaml.load`). |
| `UIRAPIA-PY-004` | Python | `high` | `CWE-502` / `CWE-829` | Unsafe ML model deserialization or remote code loading (`torch.load` without `weights_only=True`, `joblib.load`, `cloudpickle.load`/`loads`, `numpy.load(allow_pickle=True)`, or `trust_remote_code=True`). |
| `UIRAPIA-PY-005` | Python | `high` | `CWE-94` / `CWE-74` | LLM `system`/`developer` prompt injection (dynamic interpolation in messages, `SystemMessage`, or `system`/`instructions` kwargs) or untrusted LLM output passed to `eval`/`exec`/`compile`. |
| `UIRAPIA-PY-006` | Python | `high` | `CWE-295` / `CWE-327` | Disabled `TLS` certificate/hostname verification (`verify=False`, `ssl=False`, `CERT_NONE`, `_create_unverified_context`, `check_hostname = False`) or weak hash (`MD5`/`SHA-1`, honoring `usedforsecurity=False`). |
| `UIRAPIA-JS-001` | JS / TS / TSX | `high` | `CWE-95` | Dynamic code evaluation via `eval()` or `new Function()`. |
| `UIRAPIA-JS-002` | JS / TS / TSX | `high` | `CWE-79` | Dynamic HTML assigned to `.innerHTML`, `outerHTML`, or `dangerouslySetInnerHTML`. |
| `UIRAPIA-JS-003` | JS / TS / TSX | `high` | `CWE-78` | Shell command interpolated or concatenated in `child_process` `exec` / `execSync`. |
| `UIRAPIA-JS-004` | JS / TS / TSX | `high` | `CWE-94` / `CWE-74` | LLM `system`/`developer` prompt injection (`role: "system"`, `new SystemMessage`, `generateText`/`streamText`/`messages.create`/`responses.create`) or untrusted LLM output passed to `eval`/`Function`/`vm.runIn*Context`. |
| `UIRAPIA-JS-005` | JS / TS / TSX | `high` | `CWE-295` / `CWE-327` | Disabled `TLS` certificate verification (`rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED = "0"`) or weak hash (`createHash`/`subtle.digest` with `MD5`/`SHA-1`). |
| `UIRAPIA-GO-001` | Go | `high` | `CWE-78` | `exec.Command` invokes `sh -c` / `bash -c` with a dynamic command string. |
| `UIRAPIA-GO-002` | Go | `high` | `CWE-295` | TLS certificate verification disabled via `InsecureSkipVerify: true`. |
| `UIRAPIA-GO-003` | Go | `medium` | `CWE-327` | Use of broken cryptographic hash (`crypto/md5` or `crypto/sha1`). |
| `UIRAPIA-RS-001` | Rust | `high` | `CWE-78` | `Command::new("sh" \| "bash")` chained with `-c` and a non-literal command string. |
| `UIRAPIA-RS-002` | Rust | `high` | `CWE-295` | `TLS` certificate or hostname verification disabled (`danger_accept_invalid_certs(true)`, `danger_accept_invalid_hostnames(true)`, `SslVerifyMode::NONE`, `ssl_verify_peer(false)`, `ssl_verify_host(false)`). |
| `UIRAPIA-RS-003` | Rust | `high` | `CWE-321` / `CWE-1204` | Hardcoded cryptographic key, nonce, or IV passed to a recognized Rust cryptography crate (`aes-gcm`, `chacha20poly1305`, `aead`, `ring`, `aws-lc-rs`, `hmac`, `aes`, `cipher`, `cbc`, `ctr`, `orion`) with mutable-buffer kill and test/fuzz exclusion. |
| `UIRAPIA-RS-004` | Rust | `medium` | `CWE-327` / `CWE-328` | Use of cryptographically weak hash function (`md5`, `sha1`, `MessageDigest::{md5,sha1}`, `SHA1_FOR_LEGACY_USE_ONLY`), excluding `#[cfg(test)]`. |
| `UIRAPIA-JAVA-001` | Java | `high` | `CWE-78` | Dynamic OS command passed to `Runtime.exec()` or shell `ProcessBuilder`. |
| `UIRAPIA-JAVA-002` | Java | `high` | `CWE-89` | JDBC / JPA SQL or JPQL query constructed via string concatenation or `String.format`. |
| `UIRAPIA-JAVA-003` | Java | `high` | `CWE-295` / `CWE-327` | Permissive `X509TrustManager` / `NoopHostnameVerifier` TLS bypass or weak `MD5`/`SHA-1`/`ECB` cryptography. |
| `UIRAPIA-JAVA-004` | Java | `high` | `CWE-502` | Unsafe Java deserialization via `ObjectInputStream.readObject()` or `XMLDecoder`. |
| `UIRAPIA-PHP-001` | PHP | `high` | `CWE-78` | Unescaped dynamic command passed to `exec`, `system`, `shell_exec`, `passthru`, or backticks. |
| `UIRAPIA-PHP-002` | PHP | `high` | `CWE-89` | SQL query constructed via concatenation/interpolation in PDO, `mysqli`, or `DB::raw`. |
| `UIRAPIA-PHP-003` | PHP | `high` | `CWE-79` | Unescaped `$_GET`/`$_POST`/`$_REQUEST`/`$_COOKIE` taint echoed directly to HTML. |
| `UIRAPIA-PHP-004` | PHP | `high` | `CWE-94` / `CWE-502` | `eval`, `preg_replace /e`, unrestricted `unserialize()`, or dynamic `include`/`require`. |
| `UIRAPIA-PHP-005` | PHP | `high` | `CWE-798` | Hardcoded credential constant defined via `define('DB_PASSWORD', ...)`. |
| `UIRAPIA-PHP-006` | PHP | `high` | `CWE-295` / `CWE-327` | Disabled `TLS` certificate verification (`CURLOPT_SSL_VERIFYPEER`, `CURLOPT_SSL_VERIFYHOST`, `verify_peer`, `verify_peer_name`) or weak hash (`md5`/`sha1`/`md5_file`/`sha1_file`/`hash*`). |
| `UIRAPIA-CPP-001` | C / C++ | `high` | `CWE-120` | Unbounded write (`gets`, `strcpy`, `wcscpy`, `strcat`, `sprintf`, unbounded `scanf("%s")`). |
| `UIRAPIA-CPP-002` | C / C++ | `high` | `CWE-134` | Non-literal format string passed to `printf`, `fprintf`, `snprintf`, or `syslog`. |
| `UIRAPIA-CPP-003` | C / C++ | `high` | `CWE-78` | Dynamic command string passed to `system()`, `_wsystem()`, or `popen()`. |
| `UIRAPIA-CPP-004` | C / C++ | `high` | `CWE-416` / `CWE-415` | Branch-aware use-after-free, double `free`/`delete`, or insecure `mktemp`/`tmpnam`. |
| `UIRAPIA-CPP-005` | C / C++ | `high` | `CWE-295` / `CWE-327` | Disabled `TLS` certificate verification (`CURLOPT_SSL_VERIFYPEER=0`, `CURLOPT_SSL_VERIFYHOST=0`, `SSL_VERIFY_NONE`) or weak hash (`MD5`/`SHA1`/`EVP_md5`/`EVP_sha1`). |
| `UIRAPIA-RB-001` | Ruby / Rails | `high` | `CWE-78` | Single-string dynamic `system`/`exec`/`popen`/`Open3` or interpolated backtick subshell. |
| `UIRAPIA-RB-002` | Ruby / Rails | `high` | `CWE-89` | ActiveRecord / SQL query constructed via `#{...}` interpolation or `+` concatenation. |
| `UIRAPIA-RB-003` | Ruby / Rails | `high` | `CWE-94` / `CWE-502` | Dynamic `eval`/`send`/`constantize` or unsafe `Marshal.load` / `YAML.load`. |
| `UIRAPIA-RB-004` | Ruby / Rails | `medium` | `CWE-79` / `CWE-352` | `.html_safe` / `raw()` on unescaped dynamic expressions or skipped Rails CSRF protection. |
| `UIRAPIA-RB-005` | Ruby / Rails | `high` | `CWE-295` / `CWE-327` | Disabled `TLS` certificate verification (`VERIFY_NONE` assignment or hash option) or weak hash (`Digest::{MD5,SHA1}`, `OpenSSL::Digest`, `OpenSSL::HMAC`). |

## 2. Contextual Secrets (`uirapia-secrets` — 4 Rules)

| Rule ID | Default Severity | Primary CWE | Summary |
| :--- | :--- | :--- | :--- |
| `UIRAPIA-SEC-001` | `critical` | `CWE-798` | Hardcoded cloud, VCS, registry, or database credential (`AWS` `AKIA`/`ASIA`, `GitHub` `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`/`github_pat_`, `Google`/`Gemini` `AIza`, `GitLab` `glpat-`, `npm_`, `pypi-`, `rubygems_`, `dckr_pat_`, `dop_v1_`, `hvs.`, `tskey-`, Azure `AccountKey=`, GCP `service_account` `private_key_id`, or database URL passwords across `postgres`/`postgresql`/`mysql`/`mongodb`/`mongodb+srv`/`redis`/`rediss`/`amqp`/`amqps`). Suppresses exact AWS documentation placeholders and trivial dummy DB passwords, and lowers confidence to `low` in docs, test paths, and Rust `#[cfg(test)]` blocks. |
| `UIRAPIA-SEC-002` | `critical` | `CWE-798` | Hardcoded AI, SaaS, payment, or webhook API token (`Anthropic`, `OpenAI` `sk-proj-`/`sk-svcacct-`/`sk-admin-`, `Stripe` `sk_live_`/`rk_live_`/`whsec_` + legacy `sk-live-`, `Slack`, `HuggingFace` `hf_`, `OpenRouter` `sk-or-v1-`, `Groq` `gsk_`, `Perplexity` `pplx-`, `xAI` `xai-`, `Replicate` `r8_`, `SendGrid` `SG.`). |
| `UIRAPIA-SEC-003` | `critical` | `CWE-798` | Hardcoded `PEM` private key block (`RSA`/`EC`/`OPENSSH`/`DSA`/`PKCS#8 ENCRYPTED PRIVATE KEY`) with validated key body and full multiline/escaped-block scrubbing. |
| `UIRAPIA-SEC-004` | `high` | `CWE-798` | High-entropy secret literal assigned to a quoted or unquoted credential identifier (`api_key`, `secret_key`, `client_secret`, `access_token`, `jwt_secret`, `password`, `passwd`, `auth_token`, `bearer_token`, `webhook_secret`, `signing_secret`, `encryption_key`, `master_key`, `private_key`), retaining uppercase hex/Base32 keys while suppressing constants, UUIDs, SHA-256/prefixed hashes, SRI digests, key/config paths, and placeholders. |

## 3. Reachable Software Composition Analysis (`uirapia-sca` — 1 Rule)

| Rule ID | Default Severity | Primary CWE | Summary |
| :--- | :--- | :--- | :--- |
| `UIRAPIA-SCA-001` | Advisory-driven (`low`–`critical`) | `CWE-1395` (+ advisory `CWE`) | Locked dependency version falls within an affected multi-branch `OSV` range (`introduced`/`fixed`/`last_affected`/`limit`, or legacy `< fixed_version`) in the built-in or synced `OSV.dev` catalog, enriched with `reachable` (`true` direct, `null` transitive via imported parent, `false` not directly imported), `epss`, `epss_percentile`, and `kev` across 16 lockfile/manifest formats plus `apk`/`dpkg` container databases. |

## 4. IaC, CI/CD, Cloud & Agentic Security (`uirapia-iac` — 29 Rules)

| Rule ID | Target | Default Severity | Primary CWE | Summary |
| :--- | :--- | :--- | :--- | :--- |
| `UIRAPIA-MCP-001` | `mcp.json` / `*.mcp.jsonc` / `opencode.json*` / `claude_desktop_config.json` / `.codex/config.toml` / `.gemini/settings.json` / `cline_mcp_settings.json` | `high` | `CWE-829` / `CWE-250` / `CWE-319` | MCP server executes unpinned remote packages (`@latest`, unpinned `npx`/`pnpx`/`bunx -y`, `uvx`, or `pipx run`/`install` without exact `@X.Y.Z` / `==X.Y.Z` pinning), network fetchers, inline or unrestricted shell servers, broad filesystem/sensitive host mounts (`/`, `~`, `$HOME`, `/etc`, `/var/run/docker.sock`), or plaintext remote `http://` SSE/HTTP endpoints. |
| `UIRAPIA-MCP-002` | `mcp.json` / `*.mcp.jsonc` / `opencode.json*` / `claude_desktop_config.json` / `.codex/config.toml` / `.gemini/settings.json` / `cline_mcp_settings.json` | `critical` | `CWE-798` | Hardcoded credential literal stored inside MCP server `env`/`environment` or remote HTTP/SSE `headers`/`http_headers` block. |
| `UIRAPIA-MCP-003` | `SKILL.md` / `AGENTS.md` / `AGENTS.override.md` / `CLAUDE.md` / `CLAUDE.local.md` / `GEMINI.md` / `copilot-instructions.md` / `.github/instructions/*.instructions.md` / `.cursor/rules/*.mdc` / `.cursorrules` / `.windsurfrules` / `.clinerules` | `high` | `CWE-74` | Indirect prompt injection in closed/unclosed HTML comments or visible/CSS-hidden imperative overrides, Base64-encoded override payloads, Markdown image or link-reference exfiltration URLs, invisible Unicode tags/zero-width/BiDi overrides, or covert curl/wget exfiltration and pipe-to-shell commands. |
| `UIRAPIA-GHA-001` | `.github/workflows/*.yml` | `medium` | `CWE-829` | GitHub Action referenced by mutable branch (`@main`, `@master`, `@latest`) instead of a full 40-character commit SHA. |
| `UIRAPIA-GHA-002` | `.github/workflows/*.yml` | `high` | `CWE-78` | Injectable `${{ github.event.* }}` / `github.head_ref` interpolated directly into `run:`. |
| `UIRAPIA-GHA-003` | `.github/workflows/*.yml` | `high` | `CWE-829` | `pull_request_target` workflow checks out untrusted PR head ref (`github.event.pull_request.head.*`, `github.head_ref`, `refs/pull/*`). |
| `UIRAPIA-GHA-004` | `.github/workflows/*.yml` | `medium` | `CWE-250` | Workflow grants `permissions: write-all` or omits explicit least-privilege `permissions:` at workflow level or on every job. |
| `UIRAPIA-GHA-005` | `.github/workflows/*.yml` | `medium` | `CWE-522` | `actions/checkout` on an untrusted workflow trigger omits `persist-credentials: false`. |
| `UIRAPIA-DOCKER-001` | `Dockerfile*` | `high` | `CWE-295` | Dockerfile disables TLS verification or configures plaintext HTTP package registries. |
| `UIRAPIA-DOCKER-002` | `Dockerfile*` | `medium` | `CWE-250` | Final stage of Dockerfile explicitly runs container as `USER root` or `USER 0`. |
| `UIRAPIA-DOCKER-003` | `Dockerfile*` | `medium` | `CWE-829` | `FROM` base image uses `:latest` or omits an immutable version tag or `@sha256:` digest (exempting `scratch`, `ARG` refs, and prior stage aliases). |
| `UIRAPIA-DOCKER-004` | `Dockerfile*` | `high` | `CWE-829` | Remote `ADD http(s)://`/`ftp://` without `--checksum=` or unverified `curl`/`wget ... \| sh` pipe-to-shell inside `RUN`. |
| `UIRAPIA-K8S-001` | Kubernetes / Helm YAML | `critical` | `CWE-250` | Workload enables `privileged: true` or dangerous Linux capabilities (`SYS_ADMIN`, `ALL`, `NET_ADMIN`, `SYS_PTRACE`, `SYS_MODULE`). |
| `UIRAPIA-K8S-002` | Kubernetes / Helm YAML | `high` | `CWE-250` | Workload enables `hostNetwork`/`hostPID`/`hostIPC` or mounts sensitive `hostPath` (`/` / `/etc` / `/proc` / container sockets). |
| `UIRAPIA-K8S-003` | Kubernetes / Helm YAML | `medium` | `CWE-250` | Workload `securityContext` sets `runAsUser: 0`, `runAsNonRoot: false`, or `allowPrivilegeEscalation: true`. |
| `UIRAPIA-K8S-004` | RBAC `Role` / `ClusterRole` | `high` | `CWE-269` | RBAC policy grants wildcard `*` verbs/resources, wildcard access to `secrets`, or `escalate`/`bind`/`impersonate` verbs. |
| `UIRAPIA-K8S-005` | Kubernetes / Helm YAML | `medium` | `CWE-829` | Workload container image uses `:latest` or omits an immutable version tag/`@sha256:` digest (ignoring dynamic Helm templates). |
| `UIRAPIA-TF-001` | Terraform / OpenTofu (`.tf` / `.tofu` / `*.json`) | `high` | `CWE-284` | AWS/GCP/Azure security group or firewall opens all ports or admin/DB ports to `0.0.0.0/0` / `::/0` ingress. |
| `UIRAPIA-TF-002` | Terraform / OpenTofu (`.tf` / `.tofu` / `*.json`) | `high` | `CWE-732` | S3 bucket/ACL/public-access-block, GCS IAM (`allUsers`), Azure Storage, or RDS enables public access. |
| `UIRAPIA-TF-003` | Terraform / OpenTofu (`.tf` / `.tofu` / `*.json`) | `high` | `CWE-311` | RDS, EBS/EFS, Azure Disk/Storage, or managed database disables or omits encryption at rest (`storage_encrypted` / `encrypted`). |
| `UIRAPIA-TF-004` | Terraform / OpenTofu (`.tf` / `.tofu` / `*.json`) | `high` | `CWE-269` | IAM policy (`aws_iam_policy_document`, `jsonencode`, JSON heredoc) grants `Action: "*"` on `Resource: "*"` or GCP `roles/owner`. |
| `UIRAPIA-TF-005` | Terraform / OpenTofu (`.tf` / `.tofu` / `*.json`) | `medium` | `CWE-319` | LB listener uses plaintext `HTTP` (without HTTPS redirect), Cloud SQL disables `require_ssl = false`, or legacy TLS 1.0/1.1 policy is configured across AWS/GCP/Azure. |
| `UIRAPIA-IMG-001` | OCI Image Config (`config.json`) | `medium` | `CWE-250` | OCI container runtime executes as `root`: explicit `root`/`0` (`root:*`/`0:*`) is always flagged even when `Cmd`/`Entrypoint` is omitted, while omitted/empty `User` is flagged when `Cmd` or `Entrypoint` is present (avoiding `scratch`/data-only false positives). |
| `UIRAPIA-IMG-002` | OCI Image Config & Build History | `critical` | `CWE-798` | Hardcoded secret or credential baked into `config.Env` or `history[].created_by` build steps. |
| `UIRAPIA-IMG-003` | OCI Image Config & Build History | `high` | `CWE-829` / `CWE-295` / `CWE-284` | Image exposes admin ports (`22`/`23`/`2375`, `CWE-284`), injects `LD_PRELOAD` or executes `curl\|sh` (`CWE-829`), or disables TLS verification (`CWE-295`). |
| `UIRAPIA-SUMEX-001` | Sumex Pipeline (`.sumex/*.ts`) | `high` | `CWE-78` | `step(...)` `command` invokes a shell interpreter (`sh`/`bash`/`pwsh`/`cmd -c`) or `curl\|sh` pipe instead of direct `argv` isolation. |
| `UIRAPIA-SUMEX-002` | Sumex Pipeline (`.sumex/*.ts`) | `high` | `CWE-200` | `env_allowlist` exposes sensitive tokens or wildcard `"*"` on untrusted PR stages or shared `isolation: "warm"` workers. |
| `UIRAPIA-SUMEX-003` | Sumex Pipeline (`.sumex/*.ts`) | `high` | `CWE-22` / `CWE-345` | `workdir`/`outputs` escapes repository root (`..`/absolute/`~/`, `CWE-22`) or `release`/`post_merge` side-effect step omits `cache_policy: "disabled"` (`CWE-345`). |
| `UIRAPIA-SUMEX-004` | Sumex Pipeline (`.sumex/*.ts`) | `medium` | `CWE-400` / `CWE-74` | `step(...)` omits bounded `resources` (`timeout_ms`/`memory_mb`, `CWE-400`) or `evalStep(...)` `rubric`/`prompt` contains prompt-injection overrides or invisible Unicode/BiDi characters (`CWE-74`). |

## 5. Multi-Domain Attack-Chain Correlation Patterns (5 Patterns)

![Deterministic Multi-Domain Attack-Chain Correlation Example](../assets/attack-chain-example.svg)

Post-VEX correlation patterns ([ADR 0018](../adr/0018-deterministic-multi-domain-attack-chain-correlation.md)) are **not** counted in the `72` single-engine detection rules table above, because they synthesize cross-domain chains over already-detected active findings without mutating severities or fingerprints. Inspect any pattern via `uirapia rules explain <PATTERN_ID>` or MCP `uirapia_explain_rule`:

- **`UIRAPIA-CHAIN-001`** (`iac`, `high`/`critical`, `CWE-284`, `A05:2021`): Exposed/Privileged Infrastructure -> Application/Dependency Exploitation.
- **`UIRAPIA-CHAIN-002`** (`iac`, `high`/`critical`, `CWE-74`, `LLM01:2025`): Agent / MCP Surface -> Application Sink or Credential Pivot.
- **`UIRAPIA-CHAIN-003`** (`secrets`, `critical`/`high`, `CWE-798`, `A07:2021`): Credential Exposure -> Exposed Runtime or Exploitable Sink (cross-engine).
- **`UIRAPIA-CHAIN-004`** (`iac`, `high`/`critical`, `CWE-829`, `A08:2021`): CI/CD Supply-Chain Drift -> Untrusted Execution or Token Exposure.
- **`UIRAPIA-CHAIN-005`** (`iac`, `high`/`critical`, `CWE-250`, `A05:2021`): Privileged Container/Cloud Posture -> Network or Data Exposure (distinct rule IDs).
