// SPDX-License-Identifier: Apache-2.0

//! `Tree-sitter` CST/AST `SAST` engine and lightweight intraprocedural taint tracking.

mod common;
mod cpp;
mod custom_rules;
mod go;
mod java;
mod js;
mod php;
mod python;
mod ruby;
mod rust_lang;
mod yaml_manifest;

use uirapia_core::{EngineKind, Finding, RuleMetadata, ScannedFile};

pub use custom_rules::CustomRuleSet;

/// Returns the canonical identifier of the `sast` subsystem.
#[must_use]
pub const fn subsystem_name() -> &'static str {
    "uirapia-sast"
}

/// Returns the canonical [`EngineKind`] emitted by `uirapia-sast`.
#[must_use]
pub const fn default_engine_kind() -> EngineKind {
    EngineKind::Sast
}

/// Returns metadata for all built-in structural `SAST` rules.
///
/// # Examples
///
/// ```
/// use uirapia_sast::builtin_rules;
///
/// let rules = builtin_rules();
/// assert!(rules.len() >= 38);
/// assert!(rules.iter().any(|r| r.id == "UIRAPIA-PY-001"));
/// ```
#[must_use]
pub fn builtin_rules() -> Vec<RuleMetadata> {
    let mut all = Vec::with_capacity(38);
    all.extend(python::rules());
    all.extend(js::rules());
    all.extend(go::rules());
    all.extend(rust_lang::rules());
    all.extend(java::rules());
    all.extend(php::rules());
    all.extend(cpp::rules());
    all.extend(ruby::rules());
    all
}

/// Parses `file` at most once with `Tree-sitter` and evaluates structural AST security rules.
///
/// # Examples
///
/// ```
/// use std::path::PathBuf;
/// use uirapia_core::{LineIndex, ScannedFile};
/// use uirapia_sast::scan_file;
///
/// let content = "import subprocess\nsubprocess.run(user_cmd, shell=True)\n";
/// let file = ScannedFile {
///     abs_path: PathBuf::from("app.py"),
///     rel_path: PathBuf::from("app.py"),
///     line_index: LineIndex::new(content),
///     content: content.to_string(),
/// };
/// let findings = scan_file(&file);
/// assert!(findings.iter().any(|f| f.rule_id == "UIRAPIA-PY-001" && f.start.line.get() == 2));
/// ```
pub fn scan_file(file: &ScannedFile) -> Vec<Finding> {
    scan_file_with_custom(file, None)
}

/// Parses `file` at most once with `Tree-sitter` and evaluates built-in and optional custom YAML
/// `Tree-sitter` security rules on the shared CST.
pub fn scan_file_with_custom(file: &ScannedFile, custom: Option<&CustomRuleSet>) -> Vec<Finding> {
    let mut findings = if let Some(ext) = file.extension_str()
        && ext.len() <= 8
        && ext.is_ascii()
    {
        let mut lower = [0u8; 8];
        for (dst, &src) in lower.iter_mut().zip(ext.as_bytes()) {
            *dst = src.to_ascii_lowercase();
        }
        match lower.get(..ext.len()).unwrap_or(&[]) {
            b"py" => python::scan(file, custom),
            b"js" | b"jsx" | b"ts" | b"tsx" | b"mjs" | b"cjs" | b"mts" | b"cts" => {
                js::scan(file, custom)
            }
            b"go" => go::scan(file, custom),
            b"rs" => rust_lang::scan(file, custom),
            b"java" => java::scan(file, custom),
            b"php" | b"phtml" | b"php5" | b"inc" => php::scan(file, custom),
            b"c" | b"h" => cpp::scan(file, false, custom),
            b"cc" | b"cpp" | b"cxx" | b"hpp" | b"hh" | b"hxx" => cpp::scan(file, true, custom),
            b"rb" | b"rake" => ruby::scan(file, custom),
            _ => Vec::new(),
        }
    } else if file.file_name_str() == Some("Rakefile") {
        ruby::scan(file, custom)
    } else {
        Vec::new()
    };
    findings.sort_by(|a, b| {
        (a.start.line, a.start.column, &a.rule_id).cmp(&(b.start.line, b.start.column, &b.rule_id))
    });
    findings.dedup_by(|a, b| a.start == b.start && a.rule_id == b.rule_id);
    uirapia_core::disambiguate_v2_fingerprints(&mut findings);
    findings
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use serde::Deserialize;
    use uirapia_core::{CweId, LineIndex, ScannedFile, Severity};

    use super::*;

    fn mem_file(rel_path: &str, content: &str) -> ScannedFile {
        ScannedFile {
            abs_path: PathBuf::from(rel_path),
            rel_path: PathBuf::from(rel_path),
            content: content.to_string(),
            line_index: LineIndex::new(content),
        }
    }

    #[derive(Debug, Deserialize)]
    struct CorpusManifest {
        expected_findings: Vec<ExpectedItem>,
        must_be_clean_files: Vec<String>,
    }

    #[derive(Debug, Deserialize)]
    struct ExpectedItem {
        file: String,
        rule_id: String,
        line: usize,
        column: usize,
        cwe: String,
        severity: String,
    }

    type ExpectedTuple<'a> = (&'a str, usize, usize, &'a str, &'a str);

    fn verify_corpus_dir(rel_dir: &str) {
        let base = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(rel_dir);
        let manifest_raw = fs::read_to_string(base.join("expected.findings.json"));
        assert!(manifest_raw.is_ok());
        let Ok(raw) = manifest_raw else {
            return;
        };
        let parsed: Result<CorpusManifest, _> = serde_json::from_str(&raw);
        assert!(parsed.is_ok());
        let Ok(manifest) = parsed else {
            return;
        };

        for clean_name in &manifest.must_be_clean_files {
            let clean_src = fs::read_to_string(base.join(clean_name)).unwrap_or_default();
            assert_ne!(clean_src.len(), 0);
            let scanned = mem_file(clean_name, &clean_src);
            assert_eq!(scan_file(&scanned).len(), 0, "FP in {rel_dir}/{clean_name}");
        }

        let mut expected_by_file: std::collections::BTreeMap<&str, Vec<ExpectedTuple<'_>>> =
            std::collections::BTreeMap::new();
        for exp in &manifest.expected_findings {
            if exp.rule_id.starts_with("UIRAPIA-")
                && !exp.rule_id.starts_with("UIRAPIA-SEC-")
                && !exp.rule_id.starts_with("UIRAPIA-SCA-")
            {
                expected_by_file
                    .entry(exp.file.as_str())
                    .or_default()
                    .push((
                        exp.rule_id.as_str(),
                        exp.line,
                        exp.column,
                        exp.cwe.as_str(),
                        exp.severity.as_str(),
                    ));
            }
        }
        for (file_rel, mut want) in expected_by_file {
            let unsafe_src = fs::read_to_string(base.join(file_rel)).unwrap_or_default();
            assert_ne!(unsafe_src.len(), 0, "missing {rel_dir}/{file_rel}");
            let findings = scan_file(&mem_file(file_rel, &unsafe_src));
            let mut got: Vec<(String, usize, usize, String, String)> = findings
                .into_iter()
                .map(|f| {
                    (
                        f.rule_id,
                        f.start.line.get(),
                        f.start.column.get(),
                        f.cwe.map(|c| c.to_string()).unwrap_or_default(),
                        f.severity.as_str().to_string(),
                    )
                })
                .collect();
            got.sort();
            want.sort_unstable();
            let want_owned: Vec<(String, usize, usize, String, String)> = want
                .into_iter()
                .map(|(r, l, c, cw, s)| (r.to_string(), l, c, cw.to_string(), s.to_string()))
                .collect();
            assert_eq!(got, want_owned, "manifest mismatch in {rel_dir}/{file_rel}");
        }
    }

    #[test]
    fn builtin_rules_exposes_all_sast_rules() {
        let rules = builtin_rules();
        assert_eq!(rules.len(), 38);
        assert_eq!(subsystem_name(), "uirapia-sast");
        assert_eq!(default_engine_kind(), EngineKind::Sast);
    }

    #[test]
    fn python_rules_detect_unsafe_and_ignore_comments_strings_and_parameterized_sql() {
        let unsafe_py = "\
import subprocess, pickle, yaml

def vuln(host, uid, code, blob):
    subprocess.run(f\"ping {host}\", shell=True)
    cursor.execute(\"SELECT * FROM u WHERE id = \" + uid)
    eval(code)
    pickle.loads(blob)
    yaml.load(blob)
";
        let findings = scan_file(&mem_file("vuln.py", unsafe_py));
        assert_eq!(findings.len(), 5);
        let first = findings.first();
        assert!(first.is_some());
        if let Some(f0) = first {
            assert_eq!(f0.rule_id, "UIRAPIA-PY-001");
            assert_eq!(f0.start.line.get(), 4);
            assert_eq!(f0.start.column.get(), 5);
            assert_eq!(f0.severity, Severity::High);
        }
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "UIRAPIA-PY-002" && f.start.line.get() == 5)
        );
        assert_eq!(
            findings
                .iter()
                .filter(|f| f.rule_id == "UIRAPIA-PY-003")
                .count(),
            3
        );

        let safe_py = "\
# subprocess.run(f\"ping {host}\", shell=True) and eval(user_input)
import subprocess, yaml

def safe(host, uid, raw):
    msg = \"cursor.execute('SELECT ' + uid) and pickle.loads(x)\"
    subprocess.run([\"ping\", \"-c\", \"1\", host])
    cursor.execute(\"SELECT * FROM users WHERE id = %s\", (uid,))
    yaml.safe_load(raw)
    yaml.load(raw, Loader=yaml.SafeLoader)
    return msg
";
        assert_eq!(scan_file(&mem_file("safe.py", safe_py)).len(), 0);
    }

    #[test]
    fn js_and_tsx_rules_detect_dom_xss_eval_exec_and_ignore_safe_idioms() {
        let unsafe_jsx = "\
import { exec } from 'node:child_process';
function App({ bio, cmd, src }) {
  const fn = new Function('x', src);
  exec('ls ' + cmd);
  return <div dangerouslySetInnerHTML={{ __html: bio }} />;
}
";
        let findings = scan_file(&mem_file("App.tsx", unsafe_jsx));
        assert_eq!(findings.len(), 3);
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "UIRAPIA-JS-001" && f.start.line.get() == 3)
        );
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "UIRAPIA-JS-003" && f.start.line.get() == 4)
        );
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "UIRAPIA-JS-002" && f.start.line.get() == 5)
        );

        let safe_jsx = "\
// eval(x); el.innerHTML = x; exec(`rm ${x}`);
import { execFile } from 'node:child_process';
function Safe({ host }) {
  const ok = /^[a-z]+$/.exec(host);
  execFile('ping', ['-c', '1', host]);
  return <div dangerouslySetInnerHTML={{ __html: '<b>Static</b>' }} />;
}
";
        assert_eq!(scan_file(&mem_file("Safe.tsx", safe_jsx)).len(), 0);
    }

    #[test]
    fn go_and_rust_rules_detect_shell_tls_hash_and_bound_ast_bombs() {
        let unsafe_rs = "\
use std::process::Command;
fn run(cmd: &str) {
    let _ = Command::new(\"bash\").arg(\"-c\").arg(cmd).status();
}
";
        let rs_findings = scan_file(&mem_file("lib.rs", unsafe_rs));
        assert_eq!(rs_findings.len(), 1);
        if let Some(f) = rs_findings.first() {
            assert_eq!(f.rule_id, "UIRAPIA-RS-001");
            assert_eq!(f.cwe, CweId::new(78));
            assert_eq!(f.start.line.get(), 3);
            assert_eq!(f.start.column.get(), 13);
        }

        let safe_rs = "\
// Command::new(\"sh\").arg(\"-c\").arg(untrusted)
use std::process::Command;
fn safe(host: &str) {
    let _ = Command::new(\"ping\").arg(\"-c\").arg(\"1\").arg(host).status();
    let _ = Command::new(\"sh\").arg(\"-c\").arg(\"echo ok\").status();
    let _ = Command::new(\"sh\").arg(\"-c\").arg(\"echo \\\"$1\\\"\").arg(\"sh\").arg(host).status();
}
";
        assert_eq!(scan_file(&mem_file("safe.rs", safe_rs)).len(), 0);

        // Deeply nested AST bomb (> MAX_AST_DEPTH) degrades gracefully without stack overflow.
        let deep = format!("x = {}1{}", "(".repeat(320), ")".repeat(320));
        assert_eq!(scan_file(&mem_file("bomb.py", &deep)).len(), 0);
    }

    #[test]
    fn corpus_fixtures_match_ground_truth_manifests() {
        verify_corpus_dir("testdata/corpus/python/cmd-injection");
        verify_corpus_dir("testdata/corpus/python/sqli-and-deser");
        verify_corpus_dir("testdata/corpus/python/ml-llm-security");
        verify_corpus_dir("testdata/corpus/python/tls-crypto");
        verify_corpus_dir("testdata/corpus/go/tls-and-cmd");
        verify_corpus_dir("testdata/corpus/javascript/dom-xss-and-exec");
        verify_corpus_dir("testdata/corpus/javascript/llm-security");
        verify_corpus_dir("testdata/corpus/javascript/tls-crypto");
        verify_corpus_dir("testdata/corpus/java/sqli-crypto-deser");
        verify_corpus_dir("testdata/corpus/php/web-vulns");
        verify_corpus_dir("testdata/corpus/php/tls-crypto");
        verify_corpus_dir("testdata/corpus/cpp/memory-and-format");
        verify_corpus_dir("testdata/corpus/cpp/tls-crypto");
        verify_corpus_dir("testdata/corpus/ruby/rails-vulns");
        verify_corpus_dir("testdata/corpus/ruby/tls-crypto");
        verify_corpus_dir("testdata/corpus/rust/tls-and-crypto");
        verify_corpus_dir("testdata/corpus/rust/weak-hash");
    }

    #[test]
    fn custom_yaml_rules_share_single_pass_cst_on_python_with_exact_positions() {
        let yaml = r#"# SPDX-License-Identifier: Apache-2.0
id: ORG-PY-001
license: Apache-2.0
engine: sast
languages: [python]
severity: high
confidence: high
cwe: CWE-327
owasp: "A02:2021"
message: "Banned legacy `md5()` helper invoked in Python service."
remediation: "Use `hashlib.sha256()` instead."
prefilters:
  - hashlib.md5
query: |
  (call
    function: (attribute
      object: (identifier) @mod
      attribute: (identifier) @fn) @finding
    (#eq? @mod "hashlib")
    (#eq? @fn "md5"))
"#;
        let parsed = CustomRuleSet::from_yaml_str(yaml, Path::new("org-py.yaml"));
        assert!(parsed.is_ok(), "failed compiling custom YAML: {parsed:?}");
        let Ok(rules) = parsed else {
            return;
        };
        assert_eq!(rules.metadata().len(), 1);

        let unsafe_py = "\
import hashlib
def handler(x):
    h = hashlib.md5(x)
    eval(x)
    return h
";
        let py_findings = scan_file_with_custom(&mem_file("svc.py", unsafe_py), Some(&rules));
        assert_eq!(py_findings.len(), 3);
        assert!(py_findings.iter().any(|f| {
            f.rule_id == "ORG-PY-001"
                && f.start.line.get() == 3
                && f.start.column.get() == 9
                && f.cwe == CweId::new(327)
        }));
        assert!(
            py_findings
                .iter()
                .any(|f| f.rule_id == "UIRAPIA-PY-006" && f.start.line.get() == 3)
        );
        assert!(
            py_findings
                .iter()
                .any(|f| f.rule_id == "UIRAPIA-PY-003" && f.start.line.get() == 4)
        );

        let safe_py = "\
# hashlib.md5(x) inside comment must not match
import hashlib
msg = \"hashlib.md5(x)\"
digest = hashlib.sha256(b\"ok\").hexdigest()
";
        assert_eq!(
            scan_file_with_custom(&mem_file("safe.py", safe_py), Some(&rules)).len(),
            0
        );
    }

    #[test]
    fn custom_yaml_rules_support_multi_language_typescript_go_and_rust() {
        let yaml = r#"# SPDX-License-Identifier: Apache-2.0
id: ORG-TS-001
license: Apache-2.0
engine: sast
languages:
  - typescript
  - go
  - rust
severity: medium
confidence: high
cwe: CWE-94
message: "Organization policy forbids banned_eval/BannedExec helpers."
remediation: "Use the reviewed safe wrapper."
prefilters:
  - banned_eval
  - BannedExec
query: |
  (call_expression
    function: (identifier) @finding
    (#match? @finding "^(banned_eval|BannedExec)$"))
---
id: ORG-RS-002
license: Apache-2.0
engine: sast
languages:
  - rust
severity: medium
confidence: high
cwe: CWE-94
message: "Organization policy forbids qualified sec::banned_eval calls."
remediation: "Use the reviewed safe wrapper."
prefilters:
  - banned_eval
query: |
  (call_expression
    function: (scoped_identifier
      name: (identifier) @finding)
    (#eq? @finding "banned_eval"))
"#;
        let parsed = CustomRuleSet::from_yaml_str(yaml, Path::new("org-rules.yaml"));
        assert!(parsed.is_ok(), "failed compiling custom YAML: {parsed:?}");
        let Ok(rules) = parsed else {
            return;
        };
        assert_eq!(rules.metadata().len(), 2);

        let jsx_component =
            "export const View = () => { return <div>{banned_eval('x')}</div>; };\n";
        let jsx_hits = scan_file_with_custom(&mem_file("view.tsx", jsx_component), Some(&rules));
        assert_eq!(jsx_hits.len(), 1);
        assert_eq!(
            jsx_hits.first().map(|f| f.rule_id.as_str()),
            Some("ORG-TS-001")
        );

        let module_ts = "const r = banned_eval('y');\n";
        assert_eq!(
            scan_file_with_custom(&mem_file("mod.ts", module_ts), Some(&rules)).len(),
            1
        );

        let go_src = "package main\nfunc main() { BannedExec() }\n";
        assert_eq!(
            scan_file_with_custom(&mem_file("main.go", go_src), Some(&rules)).len(),
            1
        );

        let rust_src =
            "mod sec { pub fn banned_eval(_: &str) {} }\nfn main() { sec::banned_eval(\"z\"); }\n";
        let rust_hits = scan_file_with_custom(&mem_file("main.rs", rust_src), Some(&rules));
        assert_eq!(rust_hits.len(), 1);
        assert_eq!(rust_hits.first().map(|f| f.start.line.get()), Some(2));
    }

    #[test]
    fn custom_yaml_rules_reject_malformed_queries_anchors_unknown_keys_and_collisions() {
        // 1. Built-in rule ID collision rejected.
        let collide = "\
id: UIRAPIA-PY-001
languages: [python]
severity: high
confidence: high
cwe: CWE-78
message: \"Shadow built-in rule\"
remediation: \"Pick an org prefix\"
query: (call) @finding
";
        assert!(
            CustomRuleSet::from_yaml_str(collide, Path::new("collide.yaml"))
                .is_err_and(|e| e.contains("collides"))
        );

        // 2. Malformed S-expression query rejected explicitly.
        let bad_query = "\
id: ORG-BAD-001
languages: [python]
severity: low
confidence: high
cwe: CWE-20
message: \"Broken S-exp\"
remediation: \"Fix query\"
query: (call (unclosed
";
        assert!(
            CustomRuleSet::from_yaml_str(bad_query, Path::new("bad_query.yaml"))
                .is_err_and(|e| e.contains("invalid Tree-sitter query"))
        );

        // 3. Query with zero captures rejected.
        let no_capture = "\
id: ORG-BAD-002
languages: [python]
severity: low
confidence: high
cwe: CWE-20
message: \"Missing capture\"
remediation: \"Add @finding\"
query: (call)
";
        assert!(
            CustomRuleSet::from_yaml_str(no_capture, Path::new("no_cap.yaml"))
                .is_err_and(|e| e.contains("capture"))
        );

        // 4. Unknown YAML key rejected.
        let unknown_key = "\
id: ORG-BAD-003
languages: [python]
severity: low
confidence: high
cwe: CWE-20
message: \"Unknown key\"
remediation: \"Remove unknown key\"
bogus_field: true
query: (call) @finding
";
        assert!(
            CustomRuleSet::from_yaml_str(unknown_key, Path::new("unk.yaml"))
                .is_err_and(|e| e.contains("unsupported YAML rule field"))
        );

        // 5. YAML anchor/alias rejected.
        let anchor = "\
id: &anchor_id ORG-BAD-004
languages: [python]
severity: low
confidence: high
cwe: CWE-20
message: \"Anchor test\"
remediation: \"No anchors\"
query: (call) @finding
";
        assert!(
            CustomRuleSet::from_yaml_str(anchor, Path::new("anchor.yaml"))
                .is_err_and(|e| e.contains("anchors"))
        );

        // 6. Non-SAST custom engine rejected.
        let wrong_engine = "\
id: ORG-BAD-005
engine: iac
languages: [python]
severity: low
confidence: high
cwe: CWE-20
message: \"Wrong engine\"
remediation: \"Set engine: sast\"
query: (call) @finding
";
        assert!(
            CustomRuleSet::from_yaml_str(wrong_engine, Path::new("eng.yaml"))
                .is_err_and(|e| e.contains("only `sast`"))
        );
    }

    #[test]
    fn sast_builtin_v2_fingerprints_survive_line_shifts_preserve_v1_and_separate_duplicates() {
        let base_py = "\
def handle(x):
    a = eval(x)
    b = eval(x)
    return a or b

def other(x):
    return eval(x)
";
        let shifted_py = format!("{}{base_py}", "# header comment\n".repeat(12));
        let f_base = scan_file(&mem_file("app.py", base_py));
        let f_shifted = scan_file(&mem_file("app.py", &shifted_py));
        assert_eq!(f_base.len(), 3);
        assert_eq!(f_shifted.len(), 3);

        let base_fps: Vec<&str> = f_base.iter().map(|f| f.fingerprint.as_str()).collect();
        let shift_fps: Vec<&str> = f_shifted.iter().map(|f| f.fingerprint.as_str()).collect();
        assert_eq!(base_fps, shift_fps);
        assert_ne!(base_fps.first(), base_fps.get(1));
        assert_ne!(base_fps.get(1), base_fps.get(2));
        assert_ne!(base_fps.first(), base_fps.get(2));
        assert_ne!(
            f_base.first().and_then(|f| f.legacy_fingerprint.as_deref()),
            f_shifted
                .first()
                .and_then(|f| f.legacy_fingerprint.as_deref())
        );

        let expected_v1_first =
            uirapia_core::compute_fingerprint("UIRAPIA-PY-003", "app.py", "2:eval(x)");
        assert_eq!(
            f_base.first().and_then(|f| f.legacy_fingerprint.as_deref()),
            Some(expected_v1_first.as_str())
        );

        let js_base = "const handler = (src) => {\n  return eval(src);\n};\n";
        let js_shift = format!("{}{js_base}", "// comment\n".repeat(7));
        let js_b = scan_file(&mem_file("app.ts", js_base));
        let js_s = scan_file(&mem_file("app.ts", &js_shift));
        assert_eq!(js_b.len(), 1);
        assert_eq!(js_s.len(), 1);
        assert_eq!(
            js_b.first().map(|f| &f.fingerprint),
            js_s.first().map(|f| &f.fingerprint)
        );
        assert_ne!(
            js_b.first().map(|f| &f.legacy_fingerprint),
            js_s.first().map(|f| &f.legacy_fingerprint)
        );

        let go_base = "package main\nimport \"crypto/md5\"\nfunc hashIt() { _ = md5.New() }\n";
        let go_shift = format!("package main\n{}", "// comment\n".repeat(9))
            + "import \"crypto/md5\"\nfunc hashIt() { _ = md5.New() }\n";
        assert_eq!(
            scan_file(&mem_file("hash.go", go_base))
                .first()
                .map(|f| &f.fingerprint),
            scan_file(&mem_file("hash.go", &go_shift))
                .first()
                .map(|f| &f.fingerprint)
        );

        let rs_base = "struct R;\nimpl R {\n  fn run(c: &str) { let _ = std::process::Command::new(\"sh\").arg(\"-c\").arg(c); }\n}\n";
        let rs_shift = format!("{}{rs_base}", "// banner\n".repeat(8));
        assert_eq!(
            scan_file(&mem_file("runner.rs", rs_base))
                .first()
                .map(|f| &f.fingerprint),
            scan_file(&mem_file("runner.rs", &rs_shift))
                .first()
                .map(|f| &f.fingerprint)
        );

        let c_base = "void call_it(char *s) { strcpy(dst, s); }\n";
        let c_shift = format!("{}{c_base}", "// banner\n".repeat(6));
        assert_eq!(
            scan_file(&mem_file("mem.c", c_base))
                .first()
                .map(|f| &f.fingerprint),
            scan_file(&mem_file("mem.c", &c_shift))
                .first()
                .map(|f| &f.fingerprint)
        );
    }

    #[test]
    fn sast_custom_yaml_v2_fingerprints_survive_line_shifts_and_preserve_v1() {
        let custom_yaml = "\
id: ORG-PY-EVAL-001
languages: [python]
severity: medium
confidence: high
cwe: CWE-94
message: \"Banned custom_exec\"
remediation: \"Remove custom_exec\"
query: |
  ((call function: (identifier) @fn (#eq? @fn \"custom_exec\")) @finding)
";
        let rules = CustomRuleSet::from_yaml_str(custom_yaml, Path::new("c.yaml"));
        assert!(rules.is_ok());
        if let Ok(set) = rules {
            let py_c = "def work(v):\n    custom_exec(v)\n";
            let py_c_shift = format!("{}{py_c}", "# note\n".repeat(10));
            let c1 = scan_file_with_custom(&mem_file("c.py", py_c), Some(&set));
            let c2 = scan_file_with_custom(&mem_file("c.py", &py_c_shift), Some(&set));
            assert_eq!(c1.len(), 1);
            assert_eq!(
                c1.first().map(|f| &f.fingerprint),
                c2.first().map(|f| &f.fingerprint)
            );
            assert_ne!(
                c1.first().map(|f| &f.legacy_fingerprint),
                c2.first().map(|f| &f.legacy_fingerprint)
            );
        }
    }

    #[test]
    fn rust_tls_rule_detects_bypasses_and_line_shift_resilient_fingerprints() {
        let unsafe_rs = "\
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};

fn build_clients() {
    let _c = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build();
    let _h = native_tls::TlsConnector::builder()
        .danger_accept_invalid_hostnames((true))
        .build();
    let mut ssl = SslConnector::builder(SslMethod::tls()).ok();
    if let Some(ref mut b) = ssl {
        b.set_verify(openssl::ssl::SslVerifyMode::NONE);
    }
    let mut easy = curl::easy::Easy::new();
    let _ = easy.ssl_verify_peer(false);
    let _ = easy.ssl_verify_host(false);
}

#[cfg(not(test))]
fn prod_only_client() {
    let _ = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build();
}
";
        let findings = scan_file(&mem_file("src/client.rs", unsafe_rs));
        assert_eq!(findings.len(), 6);
        let expected: &[(usize, usize)] =
            &[(5, 10), (8, 10), (12, 11), (15, 18), (16, 18), (22, 10)];
        for (idx, &(exp_line, exp_col)) in expected.iter().enumerate() {
            let found = findings.get(idx);
            assert!(found.is_some());
            if let Some(f) = found {
                assert_eq!(f.rule_id, "UIRAPIA-RS-002");
                assert_eq!(f.cwe, CweId::new(295));
                assert_eq!(f.severity, Severity::High);
                assert_eq!(f.start.line.get(), exp_line);
                assert_eq!(f.start.column.get(), exp_col);
                assert_eq!(f.fingerprint.len(), 64);
            }
        }

        let shifted = format!("\n\n{unsafe_rs}");
        let shifted_findings = scan_file(&mem_file("src/client.rs", &shifted));
        assert_eq!(
            findings.first().map(|f| &f.fingerprint),
            shifted_findings.first().map(|f| &f.fingerprint)
        );
    }

    #[test]
    fn rust_tls_rule_suppresses_safe_and_test_contexts() {
        let safe_rs = "\
// danger_accept_invalid_certs(true)
fn safe(flag: bool, cert: reqwest::Certificate) {
    let _s = \"ssl_verify_peer(false)\";
    let _c = reqwest::Client::builder()
        .add_root_certificate(cert)
        .danger_accept_invalid_certs(false)
        .danger_accept_invalid_hostnames(false)
        .danger_accept_invalid_certs(flag)
        .build();
    let _ssl = SslVerifyMode::PEER;
    ssl.set_verify(SslVerifyMode::PEER);
    easy.ssl_verify_peer(true);
    easy.ssl_verify_host(true);
}

#[cfg(test)]
mod tests {
    #[test]
    fn mock() {
        let _ = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .build();
    }
}

#[cfg(all(unix, test))]
fn unix_test_helper() {
    let _ = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build();
}

#[cfg(any(test, feature = \"test-utils\"))]
fn test_util_helper() {
    let _ = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build();
}

#[cfg_attr(test, allow(dead_code))]
fn cfg_attr_test_helper() {
    let _ = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build();
}

#[tokio::test]
async fn async_mock() {
    let _ = native_tls::TlsConnector::builder()
        .danger_accept_invalid_hostnames(true)
        .build();
}
";
        assert_eq!(scan_file(&mem_file("src/safe.rs", safe_rs)).len(), 0);

        let inner_cfg_test =
            "#![cfg(test)]\nfn h() { let _ = c.danger_accept_invalid_certs(true); }\n";
        assert_eq!(
            scan_file(&mem_file("src/test_helpers.rs", inner_cfg_test)).len(),
            0
        );

        let prod_in_test_paths = "fn h() { let _ = c.danger_accept_invalid_certs(true); }\n";
        for path in [
            "tests/integration.rs",
            "crates/foo/tests/http.rs",
            "benches/tls.rs",
            "fuzz/fuzz_targets/fuzz_tls.rs",
            "src/client_test.rs",
            "src/client_tests.rs",
        ] {
            assert_eq!(
                scan_file(&mem_file(path, prod_in_test_paths)).len(),
                0,
                "expected test/fuzz path `{path}` to suppress UIRAPIA-RS-002"
            );
        }

        // `#[cfg_attr(feature = "foo", test)]` is still compiled in non-test builds.
        let cond_test = "#[cfg_attr(feature = \"foo\", test)]\nfn h() { let _ = c.danger_accept_invalid_certs(true); }\n";
        assert_eq!(scan_file(&mem_file("src/cond.rs", cond_test)).len(), 1);
    }

    #[test]
    fn rust_crypto_rule_detects_hardcoded_keys_nonces_and_ivs() {
        let unsafe_rs = "\
use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce};
use chacha20poly1305::{ChaCha20Poly1305, XNonce};
use ring::hmac;

const BYTE_VAL: u8 = 0x42;
const STATIC_KEY: [u8; 32] = [BYTE_VAL; 32];
static STATIC_IV: [u8; 16] = [1u8; 16];

fn run() {
    let local_key = [0u8; 32];
    let wrapped = Key::<Aes256Gcm>::from_slice(&local_key);
    let _c1 = Aes256Gcm::new(wrapped);
    let _c2 = Aes256Gcm::new_from_slice(&STATIC_KEY);
    let _c3 = ChaCha20Poly1305::new_from_slice(b\"0123456789abcdef0123456789abcdef\");
    let _n1 = Nonce::from_slice(b\"unique nonce\");
    let _n2 = XNonce::from_slice(&[0u8; 24]);
    let _n3 = aws_lc_rs::aead::Nonce::try_assume_unique_for_key([0u8; 12]);
    let _h1 = hmac::Key::new(hmac::HMAC_SHA256, b\"hardcoded-hmac\");
    let _cbc = cbc::Encryptor::<aes::Aes128>::new_from_slices(b\"0123456789abcdef\", &STATIC_IV);
}

#[cfg(not(test))]
fn prod_only() {
    let _ = aes_gcm::Nonce::from_slice(b\"0123456789ab\");
}
";
        let findings = scan_file(&mem_file("src/crypto.rs", unsafe_rs));
        let summary: Vec<(usize, String)> = findings
            .iter()
            .filter_map(|f| {
                assert_eq!(f.rule_id, "UIRAPIA-RS-003");
                assert_eq!(f.severity, Severity::High);
                assert_eq!(f.fingerprint.len(), 64);
                Some((f.start.line.get(), f.cwe?.to_string()))
            })
            .collect();
        assert_eq!(
            summary,
            vec![
                (12, "CWE-321".to_string()),
                (13, "CWE-321".to_string()),
                (14, "CWE-321".to_string()),
                (15, "CWE-1204".to_string()),
                (16, "CWE-1204".to_string()),
                (17, "CWE-1204".to_string()),
                (18, "CWE-321".to_string()),
                (19, "CWE-321".to_string()),
                (19, "CWE-1204".to_string()),
                (24, "CWE-1204".to_string()),
            ]
        );

        let wildcard_rs =
            "use aes_gcm::*;\nfn f() { let _ = Nonce::from_slice(b\"0123456789ab\"); }\n";
        let wf = scan_file(&mem_file("src/wild.rs", wildcard_rs));
        assert_eq!(wf.len(), 1);
        assert_eq!(wf.first().and_then(|f| f.cwe), CweId::new(1204));
    }

    #[test]
    fn rust_crypto_rule_handles_mutation_kill_shadowing_and_non_crypto_helpers() {
        let safe_rs = "\
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use rand_core::{OsRng, RngCore};

const STATIC_KEY: [u8; 32] = [0x42; 32];

#[allow(non_snake_case)]
fn safe(key_bytes: &[u8], STATIC_KEY: &[u8], rng_byte: u8, dyn_key: [u8; 32]) {
    let generated = Aes256Gcm::generate_key(OsRng);
    let _c1 = Aes256Gcm::new(&generated);
    let _c2 = Aes256Gcm::new_from_slice(key_bytes);
    let _c3 = Aes256Gcm::new_from_slice(STATIC_KEY);

    let mut n1 = [0u8; 12];
    OsRng.fill_bytes(&mut n1);
    let _ = Nonce::from_slice(&n1);

    let mut n2 = [0u8; 12];
    OsRng.fill_bytes(&mut n2[..]);
    let _ = Nonce::from_slice(&n2);

    let mut n3 = [0u8; 12];
    n3.as_mut_slice();
    let _ = Nonce::from_slice(&n3);

    let mut n4 = [0u8; 12];
    n4[0] = rng_byte;
    let _ = Nonce::from_slice(&n4);

    let mut k = [0u8; 32];
    k = dyn_key;
    let _ = Aes256Gcm::new_from_slice(&k);

    {
        let scoped_key = [0u8; 32];
        let _ = scoped_key;
    }

    let _markers = FramingMarkers::with_nonce(\"fuzz0000\");
}

#[cfg(test)]
mod tests {
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
    #[test]
    fn kat() {
        let _ = Aes256Gcm::new_from_slice(&[0u8; 32]);
        let _ = Nonce::from_slice(b\"0123456789ab\");
    }
}
";
        assert_eq!(scan_file(&mem_file("src/safe_crypto.rs", safe_rs)).len(), 0);

        let non_crypto = "struct Nonce;\nimpl Nonce { fn from_slice(_: &[u8]) {} }\nfn f() { Nonce::from_slice(b\"0123456789ab\"); FramingMarkers::with_nonce(\"fuzz0000\"); }\n";
        assert_eq!(scan_file(&mem_file("src/framing.rs", non_crypto)).len(), 0);

        let inner_block_shadow = "use aes_gcm::{Aes256Gcm, KeyInit};\nfn f(dyn_key: [u8; 32]) {\n    let scoped = dyn_key;\n    { let scoped = [0u8; 32]; let _ = scoped; }\n    let _ = Aes256Gcm::new_from_slice(&scoped);\n}\n";
        assert_eq!(
            scan_file(&mem_file("src/shadow.rs", inner_block_shadow)).len(),
            0
        );

        let fuzz_rs =
            "use aes_gcm::Nonce;\nfn f() { let _ = Nonce::from_slice(b\"0123456789ab\"); }\n";
        for path in [
            "tests/kat.rs",
            "benches/enc.rs",
            "fuzz/fuzz_targets/fuzz_firecracker_frame.rs",
            "src/crypto_test.rs",
        ] {
            assert_eq!(scan_file(&mem_file(path, fuzz_rs)).len(), 0);
        }

        let inner_cfg_test = format!("#![cfg(test)]\n{fuzz_rs}");
        assert_eq!(scan_file(&mem_file("src/kat.rs", &inner_cfg_test)).len(), 0);
    }

    #[test]
    fn php_005_minified_long_line_synthesizes_masked_snippet_without_truncation_leak() {
        let padding = "/* pad */\t".repeat(26);
        let raw_pw = "SuperSecretDbPasswordStraddlingByte240XYZ!";
        let php = format!("<?php {padding}define('DB_PASSWORD', '{raw_pw}');\n");
        let findings = scan_file(&mem_file("wp-config.php", &php));
        let php005 = findings.iter().find(|f| f.rule_id == "UIRAPIA-PHP-005");
        assert!(php005.is_some());
        if let Some(f) = php005 {
            let snip = f.snippet.as_deref().unwrap_or("");
            assert!(snip.starts_with("define('DB_PASSWORD', '"));
            assert!(!snip.contains(raw_pw));
            assert!(!snip.contains("StraddlingByte240"));
            assert!(!format!("{f:?}").contains(raw_pw));
        }
    }

    #[test]
    fn ts_mts_and_cts_extensions_dispatch_builtin_and_custom_rules() {
        let yaml = r#"# SPDX-License-Identifier: Apache-2.0
id: ORG-TS-EXT-001
license: Apache-2.0
engine: sast
languages: [typescript]
severity: medium
confidence: high
cwe: CWE-94
message: "Banned custom_eval helper."
remediation: "Remove custom_eval."
prefilters:
  - custom_eval
query: |
  (call_expression
    function: (identifier) @finding
    (#eq? @finding "custom_eval"))
"#;
        let parsed = CustomRuleSet::from_yaml_str(yaml, Path::new("ts-ext.yaml"));
        assert!(parsed.is_ok(), "failed compiling custom YAML: {parsed:?}");
        let Ok(rules) = parsed else {
            return;
        };

        let unsafe_ts = "export function run(src: string): void { eval(src); custom_eval(src); }\n";
        let safe_ts = "export function ok(name: string): string { return name.trim(); }\n";
        for ext in ["mts", "cts"] {
            let findings =
                scan_file_with_custom(&mem_file(&format!("mod.{ext}"), unsafe_ts), Some(&rules));
            assert!(
                findings.iter().any(|f| f.rule_id == "UIRAPIA-JS-001"),
                "expected UIRAPIA-JS-001 for .{ext}, got: {findings:?}"
            );
            assert!(
                findings.iter().any(|f| f.rule_id == "ORG-TS-EXT-001"),
                "expected ORG-TS-EXT-001 for .{ext}, got: {findings:?}"
            );
            assert_eq!(
                scan_file_with_custom(&mem_file(&format!("safe.{ext}"), safe_ts), Some(&rules))
                    .len(),
                0
            );
        }
    }
}
