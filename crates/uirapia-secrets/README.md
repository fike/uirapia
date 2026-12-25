<!-- SPDX-License-Identifier: Apache-2.0 -->

# uirapia-secrets

Contextual secret scanner using `AhoCorasick` SIMD prefiltering, bounded `regex` DFA matching, Shannon entropy scoring, cross-engine snippet scrubbing, and streaming Git history inspection (with zero `tree-sitter` dependency) for [Uirapia](https://github.com/fike/uirapia).

## Installation

```toml
[dependencies]
uirapia-secrets = "0.3"
```

## Example

```rust
use uirapia_secrets::{scrub_secrets, shannon_entropy};

assert_eq!(shannon_entropy("aaaa"), 0.0);
assert!(shannon_entropy("0123456789abcdef") > 3.5);

let token = format!("{}{}", "gho_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
let scrubbed = scrub_secrets(&format!(r#"{{"token": "{token}"}}"#));
assert!(!scrubbed.contains(&token));
```

## Documentation & License

- API Documentation: <https://docs.rs/uirapia-secrets>
- Project Documentation: <https://fike.github.io/uirapia/docs/>
- Repository: <https://github.com/fike/uirapia>
- License: [Apache-2.0](https://github.com/fike/uirapia/blob/main/LICENSE)
