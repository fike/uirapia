<!-- SPDX-License-Identifier: Apache-2.0 -->

# uirapia-core

Core domain model, single-pass workspace walker, UTF-8/UTF-16 `LineIndex`, `uirapia.toml` configuration loader, bounded no-symlink filesystem helpers, secret redaction, snippet sanitization, deterministic `SSVC v2.1` / `CISA BOD 26-04` prioritization, `OmniBOR` (`gitoid:blob:sha256`) hashing, multi-domain attack-chain correlation, extensible `SBOM`/`PURL` types, and unified `VEX` policy resolution for [Uirapia](https://github.com/fike/uirapia).

## Installation

```toml
[dependencies]
uirapia-core = "0.4"
```

## Example

```rust
use uirapia_core::{LineIndex, build_purl, parse_purl};

let index = LineIndex::new("alpha\nbeta");
let pos = index.position_at_byte("alpha\nbeta", 6);
assert_eq!((pos.line.get(), pos.column.get()), (2, 1));

let (_group, _name, purl) = build_purl("cargo", "serde", None, "1.0.210", "Cargo.lock");
let parsed = parse_purl(&purl);
assert_eq!(parsed.as_ref().map(|p| p.purl_type.as_str()), Some("cargo"));
```

## Documentation & License

- API Documentation: <https://docs.rs/uirapia-core>
- Project Documentation: <https://fike.github.io/uirapia/docs/>
- Repository: <https://github.com/fike/uirapia>
- License: [Apache-2.0](https://github.com/fike/uirapia/blob/main/LICENSE)
