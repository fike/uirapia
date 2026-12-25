<!-- SPDX-License-Identifier: Apache-2.0 -->

# uirapia-sast

Tree-sitter CST/AST static application security testing (SAST) engine, intraprocedural taint tracking, and declarative YAML custom rule pack loader for [Uirapia](https://github.com/fike/uirapia).

## Installation

```toml
[dependencies]
uirapia-sast = "0.3"
uirapia-core = "0.3"
```

## Example

```rust
use std::path::PathBuf;
use uirapia_core::{LineIndex, ScannedFile};
use uirapia_sast::{builtin_rules, scan_file};

assert!(builtin_rules().len() >= 29);

let content = "import subprocess\nsubprocess.run(user_cmd, shell=True)\n";
let file = ScannedFile {
    abs_path: PathBuf::from("app.py"),
    rel_path: PathBuf::from("app.py"),
    line_index: LineIndex::new(content),
    content: content.to_string(),
};
let findings = scan_file(&file);
assert!(findings.iter().any(|f| f.rule_id == "UIRAPIA-PY-001"));
```

## Documentation & License

- API Documentation: <https://docs.rs/uirapia-sast>
- Project Documentation: <https://fike.github.io/uirapia/docs/>
- Repository: <https://github.com/fike/uirapia>
- License: [Apache-2.0](https://github.com/fike/uirapia/blob/main/LICENSE)
