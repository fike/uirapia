// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use uirapia_core::{LineIndex, ScannedFile, decode_text_bytes};
use uirapia_sast::{CustomRuleSet, scan_file, scan_file_with_custom};

const ALL_LANG_PATHS: &[&str] = &[
    "fuzz.py",
    "fuzz.js",
    "fuzz.ts",
    "fuzz.tsx",
    "fuzz.go",
    "fuzz.rs",
    "fuzz.java",
    "fuzz.php",
    "fuzz.c",
    "fuzz.cpp",
    "fuzz.rb",
];

const CUSTOM_RULES_YAML: &str = "\
# SPDX-License-Identifier: Apache-2.0
id: FUZZ-CUSTOM-001
license: Apache-2.0
engine: sast
languages: [python, javascript, typescript, go, rust, java, c, cpp, ruby]
severity: medium
confidence: low
cwe: CWE-20
message: \"Fuzz custom identifier rule.\"
remediation: \"Keep fuzz inputs bounded.\"
prefilters:
  - sink
query: |
  (identifier) @finding
---
# SPDX-License-Identifier: Apache-2.0
id: FUZZ-CUSTOM-PHP-001
license: Apache-2.0
engine: sast
languages: [php]
severity: medium
confidence: low
cwe: CWE-20
message: \"Fuzz custom PHP rule.\"
remediation: \"Keep fuzz inputs bounded.\"
prefilters:
  - sink
query: |
  (name) @finding
";

static FUZZ_CUSTOM_RULES: LazyLock<Option<CustomRuleSet>> =
    LazyLock::new(|| CustomRuleSet::from_yaml_str(CUSTOM_RULES_YAML, Path::new("fuzz.yaml")).ok());

fn mem_file(rel: &str, content: String) -> ScannedFile {
    ScannedFile {
        abs_path: PathBuf::from(rel),
        rel_path: PathBuf::from(rel),
        content,
        line_index: LineIndex::lazy(),
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 32_768 {
        return;
    }
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    let Some(content) = decode_text_bytes(rest) else {
        return;
    };

    let idx = usize::from(selector) % (ALL_LANG_PATHS.len() + 1);
    if let Some(&rel) = ALL_LANG_PATHS.get(idx) {
        let file = mem_file(rel, content);
        let _ = scan_file_with_custom(&file, FUZZ_CUSTOM_RULES.as_ref());
    } else {
        let short: String = content.chars().take(2_048).collect();
        for &rel in ALL_LANG_PATHS {
            let file = mem_file(rel, short.clone());
            let _ = scan_file(&file);
        }
    }
});
