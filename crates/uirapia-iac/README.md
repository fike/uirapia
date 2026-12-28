<!-- SPDX-License-Identifier: Apache-2.0 -->

# uirapia-iac

Infrastructure-as-Code (`Dockerfile`, `Kubernetes`/`Helm`, `Terraform`/`OpenTofu`), `OCI` image posture, `GitHub Actions`, `Sumex` CI pipeline, `AIBOM` extraction, and AI Agent / `MCP` configuration security auditor for [Uirapia](https://github.com/fike/uirapia).

## Installation

```toml
[dependencies]
uirapia-iac = "0.4"
uirapia-core = "0.4"
```

## Example

```rust
use std::path::PathBuf;
use uirapia_core::{LineIndex, ScannedFile};
use uirapia_iac::{builtin_rules, scan_file};

assert!(builtin_rules().iter().any(|r| r.id == "UIRAPIA-DOCKER-001"));

let content = "FROM alpine:3.20\nENV NODE_TLS_REJECT_UNAUTHORIZED=0\nUSER root\n";
let file = ScannedFile {
    abs_path: PathBuf::from("Dockerfile"),
    rel_path: PathBuf::from("Dockerfile"),
    line_index: LineIndex::new(content),
    content: content.to_string(),
};
let findings = scan_file(&file);
assert!(findings.iter().any(|f| f.rule_id == "UIRAPIA-DOCKER-001"));
```

## Documentation & License

- API Documentation: <https://docs.rs/uirapia-iac>
- Project Documentation: <https://fike.github.io/uirapia/docs/>
- Repository: <https://github.com/fike/uirapia>
- License: [Apache-2.0](https://github.com/fike/uirapia/blob/main/LICENSE)
