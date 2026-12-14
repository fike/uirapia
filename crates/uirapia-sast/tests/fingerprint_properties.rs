// SPDX-License-Identifier: Apache-2.0

//! Property-based line-shift invariance tests for `uirapia/v2` `SAST` fingerprints (`#88`).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use proptest::prelude::*;
use uirapia_core::{LineIndex, ScannedFile};
use uirapia_sast::{CustomRuleSet, scan_file, scan_file_with_custom};

fn mem_file(rel_path: &str, content: &str) -> ScannedFile {
    ScannedFile {
        abs_path: PathBuf::from(rel_path),
        rel_path: PathBuf::from(rel_path),
        content: content.to_string(),
        line_index: LineIndex::new(content),
    }
}

fn prepend_comments(prefix: &str, count: usize, body: &str) -> String {
    let mut out = String::new();
    for idx in 0..count {
        let _ = writeln!(out, "{prefix} shifted header line {idx}");
    }
    out.push_str(body);
    out
}

proptest! {
    #[test]
    fn prop_sast_v2_fingerprints_invariant_under_prepended_lines_and_distinct_for_duplicates(
        prepend_lines in 0usize..50usize,
    ) {
        let py_body = "def process(user_input):\n    x = eval(user_input)\n    y = eval(user_input)\n    return x or y\n";
        let py_base = scan_file(&mem_file("app.py", py_body));
        let py_shift = scan_file(&mem_file("app.py", &prepend_comments("#", prepend_lines, py_body)));
        prop_assert_eq!(py_base.len(), 2);
        prop_assert_eq!(py_shift.len(), 2);
        prop_assert_ne!(
            py_base.first().map(|f| &f.fingerprint),
            py_base.get(1).map(|f| &f.fingerprint)
        );
        prop_assert_eq!(
            py_base.iter().map(|f| f.fingerprint.as_str()).collect::<Vec<_>>(),
            py_shift.iter().map(|f| f.fingerprint.as_str()).collect::<Vec<_>>()
        );

        let ts_body = "export const execIt = (raw: string) => { return eval(raw); };\n";
        let ts_base = scan_file(&mem_file("exec.ts", ts_body));
        let ts_shift = scan_file(&mem_file("exec.ts", &prepend_comments("//", prepend_lines, ts_body)));
        prop_assert_eq!(ts_base.len(), 1);
        prop_assert_eq!(
            ts_base.first().map(|f| &f.fingerprint),
            ts_shift.first().map(|f| &f.fingerprint)
        );

        let rs_body = "struct Svc;\nimpl Svc {\n    fn exec_cmd(arg: &str) {\n        let _ = std::process::Command::new(\"sh\").arg(\"-c\").arg(arg);\n    }\n}\n";
        let rs_base = scan_file(&mem_file("svc.rs", rs_body));
        let rs_shift = scan_file(&mem_file("svc.rs", &prepend_comments("//", prepend_lines, rs_body)));
        prop_assert_eq!(rs_base.len(), 1);
        prop_assert_eq!(
            rs_base.first().map(|f| &f.fingerprint),
            rs_shift.first().map(|f| &f.fingerprint)
        );

        let yaml = "\
id: ORG-PROP-001
languages: [python]
severity: medium
confidence: high
cwe: CWE-94
message: \"Custom call\"
remediation: \"Remove call\"
query: |
  ((call function: (identifier) @fn (#eq? @fn \"custom_call\")) @finding)
";
        let Ok(rules) = CustomRuleSet::from_yaml_str(yaml, Path::new("prop.yaml")) else {
            return Err(TestCaseError::fail("custom YAML rule must compile"));
        };
        let c_body = "def custom_fn(v):\n    return custom_call(v)\n";
        let c_base = scan_file_with_custom(&mem_file("custom.py", c_body), Some(&rules));
        let c_shift = scan_file_with_custom(
            &mem_file("custom.py", &prepend_comments("#", prepend_lines, c_body)),
            Some(&rules),
        );
        prop_assert_eq!(c_base.len(), 1);
        prop_assert_eq!(
            c_base.first().map(|f| &f.fingerprint),
            c_shift.first().map(|f| &f.fingerprint)
        );
    }
}
