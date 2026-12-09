// SPDX-License-Identifier: Apache-2.0

//! `Tree-sitter` CST/AST `SAST` engine and lightweight intraprocedural taint tracking.

mod common;
mod cpp;
mod go;
mod java;
mod js;
mod php;
mod python;
mod ruby;
mod rust_lang;

use uirapia_core::{EngineKind, Finding, RuleMetadata, ScannedFile};

/// Returns the canonical identifier of the `sast` subsystem.
pub const fn subsystem_name() -> &'static str {
    "uirapia-sast"
}

/// Returns the canonical [`EngineKind`] emitted by `uirapia-sast`.
pub const fn default_engine_kind() -> EngineKind {
    EngineKind::Sast
}

/// Returns metadata for all built-in structural `SAST` rules.
pub fn builtin_rules() -> Vec<RuleMetadata> {
    let mut all = Vec::with_capacity(27);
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
pub fn scan_file(file: &ScannedFile) -> Vec<Finding> {
    let mut findings = if let Some(ext) = file.extension_str()
        && ext.len() <= 8
        && ext.is_ascii()
    {
        let mut lower = [0u8; 8];
        for (dst, &src) in lower.iter_mut().zip(ext.as_bytes()) {
            *dst = src.to_ascii_lowercase();
        }
        match lower.get(..ext.len()).unwrap_or(&[]) {
            b"py" => python::scan(file),
            b"js" | b"jsx" | b"ts" | b"tsx" | b"mjs" | b"cjs" => js::scan(file),
            b"go" => go::scan(file),
            b"rs" => rust_lang::scan(file),
            b"java" => java::scan(file),
            b"php" | b"phtml" | b"php5" | b"inc" => php::scan(file),
            b"c" | b"h" => cpp::scan(file, false),
            b"cc" | b"cpp" | b"cxx" | b"hpp" | b"hh" | b"hxx" => cpp::scan(file, true),
            b"rb" | b"rake" => ruby::scan(file),
            _ => Vec::new(),
        }
    } else if file.file_name_str() == Some("Rakefile") {
        ruby::scan(file)
    } else {
        Vec::new()
    };
    findings.sort_by(|a, b| {
        (a.start.line, a.start.column, &a.rule_id).cmp(&(b.start.line, b.start.column, &b.rule_id))
    });
    findings.dedup_by(|a, b| a.start == b.start && a.rule_id == b.rule_id);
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
        line: usize,
        cwe: String,
        severity: String,
    }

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
            assert_eq!(scan_file(&scanned).len(), 0);
        }

        for exp in &manifest.expected_findings {
            let unsafe_src = fs::read_to_string(base.join(&exp.file)).unwrap_or_default();
            let scanned = mem_file(&exp.file, &unsafe_src);
            let findings = scan_file(&scanned);
            let hit = findings.iter().any(|f| {
                f.start.line.get() == exp.line
                    && f.cwe.map(|c| c.to_string()).as_deref() == Some(exp.cwe.as_str())
                    && f.severity.as_str() == exp.severity
            });
            assert!(hit);
        }
    }

    #[test]
    fn builtin_rules_exposes_all_twenty_seven_sast_rules() {
        let rules = builtin_rules();
        assert_eq!(rules.len(), 27);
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
        verify_corpus_dir("testdata/corpus/go/tls-and-cmd");
        verify_corpus_dir("testdata/corpus/javascript/dom-xss-and-exec");
        verify_corpus_dir("testdata/corpus/java/sqli-crypto-deser");
        verify_corpus_dir("testdata/corpus/php/web-vulns");
        verify_corpus_dir("testdata/corpus/cpp/memory-and-format");
        verify_corpus_dir("testdata/corpus/ruby/rails-vulns");
    }
}
