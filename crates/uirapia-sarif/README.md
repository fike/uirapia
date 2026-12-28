<!-- SPDX-License-Identifier: Apache-2.0 -->

# uirapia-sarif

`SARIF 2.1.0`, `CycloneDX 1.6` SBOM/**AIBOM** + `OmniBOR` (`gitoid:blob:sha256`), `OASIS CSAF 2.0` (`csaf_vex`) ingestion, and `OpenVEX v0.2.0` serialization, parsing, and deduplication library for [Uirapia](https://github.com/fike/uirapia).

## Installation

```toml
[dependencies]
uirapia-sarif = "0.4"
uirapia-core = "0.4"
```

## Example

```rust
use uirapia_sarif::{findings_to_sarif, parse_sarif_json, to_sarif_json_pretty};

let log = findings_to_sarif(&[], &[], "0.4.0");
let json = to_sarif_json_pretty(&log).expect("serialize SARIF");
let parsed = parse_sarif_json(&json).expect("parse SARIF");
assert_eq!(parsed.version, "2.1.0");
```

## Documentation & License

- API Documentation: <https://docs.rs/uirapia-sarif>
- Project Documentation: <https://fike.github.io/uirapia/docs/>
- Repository: <https://github.com/fike/uirapia>
- License: [Apache-2.0](https://github.com/fike/uirapia/blob/main/LICENSE)
