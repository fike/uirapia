<!-- SPDX-License-Identifier: Apache-2.0 -->

# uirapia-sca

Lockfile and manifest parser (16 ecosystems), `OSV.dev` / `EPSS` / `CISA KEV` advisory enrichment, lexical workspace import reachability analysis, and zero-Docker streaming OCI container image inspection for [Uirapia](https://github.com/fike/uirapia).

## Installation

```toml
[dependencies]
uirapia-sca = "0.3"
uirapia-core = "0.3"
```

## Example

```rust
use std::path::PathBuf;
use uirapia_core::{LineIndex, ScannedFile};
use uirapia_sca::is_sca_lockfile;

let lock = ScannedFile {
    abs_path: PathBuf::from("Cargo.lock"),
    rel_path: PathBuf::from("Cargo.lock"),
    line_index: LineIndex::new("version = 3\n"),
    content: "version = 3\n".to_string(),
};
assert!(is_sca_lockfile(&lock));
```

## Documentation & License

- API Documentation: <https://docs.rs/uirapia-sca>
- Project Documentation: <https://fike.github.io/uirapia/docs/>
- Repository: <https://github.com/fike/uirapia>
- License: [Apache-2.0](https://github.com/fike/uirapia/blob/main/LICENSE)
