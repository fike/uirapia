<!-- SPDX-License-Identifier: Apache-2.0 -->

# uirapia-lsp

Built-in synchronous Language Server Protocol (`LSP 3.17`) engine for real-time editor security diagnostics in [Uirapia](https://github.com/fike/uirapia).

## Installation

```toml
[dependencies]
uirapia-lsp = "0.3"
```

## Example

```rust
use std::path::PathBuf;
use uirapia_lsp::file_uri_to_path;

assert_eq!(
    file_uri_to_path("file:///workspace/app.py"),
    Some(PathBuf::from("/workspace/app.py"))
);
assert_eq!(file_uri_to_path("https://example.com"), None);
```

## Documentation & License

- API Documentation: <https://docs.rs/uirapia-lsp>
- Project Documentation: <https://fike.github.io/uirapia/docs/>
- Repository: <https://github.com/fike/uirapia>
- License: [Apache-2.0](https://github.com/fike/uirapia/blob/main/LICENSE)
