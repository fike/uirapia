// SPDX-License-Identifier: Apache-2.0

//! End-to-end CLI tests for `uirapia baseline audit`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "uirapia-baseline-audit-{prefix}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn uirapia_bin() -> &'static str {
    env!("CARGO_BIN_EXE_uirapia")
}

fn run_cli(args: &[&str]) -> Output {
    let res = Command::new(uirapia_bin())
        .args(args)
        .env("NO_COLOR", "1")
        .output();
    assert!(res.is_ok(), "failed running uirapia: {res:?}");
    res.unwrap_or_else(|_| Output {
        status: std::process::ExitStatus::default(),
        stdout: Vec::new(),
        stderr: Vec::new(),
    })
}

fn setup_native_fixture(prefix: &str) -> (TempDir, PathBuf, String, String, String, String) {
    let dir = TempDir::new(prefix);
    let py = dir.path().join("app.py");
    assert!(
        fs::write(
            &py,
            "import subprocess\nsubprocess.run(user_cmd, shell=True)\n"
        )
        .is_ok()
    );

    let scan = run_cli(&["scan", &dir.path().to_string_lossy(), "--format", "json"]);
    assert_eq!(scan.status.code(), Some(1));
    let findings: Vec<Value> = serde_json::from_slice(&scan.stdout).unwrap_or_default();
    let live_fp = findings
        .first()
        .and_then(|f| f.get("fingerprint"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let legacy_fp = findings
        .first()
        .and_then(|f| f.get("legacy_fingerprint"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    assert_eq!(live_fp.len(), 64);
    assert_eq!(legacy_fp.len(), 64);

    let orphan_fp = "e".repeat(64);
    let baseline_path = dir.path().join(".uirapia-baseline.json");
    let raw_baseline = format!(
        r#"{{
  "entries": [
    {{
      "fingerprint": "{live_fp}",
      "rule_id": "UIRAPIA-PY-001",
      "status": "not_affected",
      "justification": "live v2 match"
    }},
    {{
      "fingerprint": "{legacy_fp}",
      "rule_id": "UIRAPIA-PY-001",
      "status": "not_affected",
      "justification": "live v1 match"
    }},
    {{
      "fingerprint": "{orphan_fp}",
      "rule_id": "UIRAPIA-JS-001",
      "status": "fixed",
      "justification": "removed old code"
    }}
  ]
}}
"#
    );
    assert!(fs::write(&baseline_path, &raw_baseline).is_ok());
    (
        dir,
        baseline_path,
        raw_baseline,
        live_fp,
        legacy_fp,
        orphan_fp,
    )
}

#[test]
fn baseline_audit_native_readonly_text_and_json_output() {
    let (dir, baseline_path, raw_baseline, _, _, _) = setup_native_fixture("readonly");

    let audit_text = run_cli(&["baseline", "audit", &dir.path().to_string_lossy()]);
    assert_eq!(audit_text.status.code(), Some(1));
    let stdout_text = String::from_utf8_lossy(&audit_text.stdout);
    let stderr_text = String::from_utf8_lossy(&audit_text.stderr);
    assert!(stdout_text.contains("ORPHANED [#2] UIRAPIA-JS-001"));
    assert!(!stdout_text.contains("\x1b["));
    assert!(stderr_text.contains("3 total, 2 matched, 1 orphaned"));
    assert!(stderr_text.contains("read-only; pass --prune"));
    assert_eq!(
        fs::read_to_string(&baseline_path).unwrap_or_default(),
        raw_baseline
    );

    let report_path = dir.path().join("audit.json");
    let audit_json = run_cli(&[
        "baseline",
        "audit",
        &dir.path().to_string_lossy(),
        "--format",
        "json",
        "-o",
        &report_path.to_string_lossy(),
    ]);
    assert_eq!(audit_json.status.code(), Some(1));
    assert_eq!(audit_json.stdout.len(), 0);
    let parsed: Value = serde_json::from_str(&fs::read_to_string(&report_path).unwrap_or_default())
        .unwrap_or(Value::Null);
    assert_eq!(
        parsed.get("format").and_then(Value::as_str),
        Some("baseline")
    );
    assert_eq!(parsed.get("total_entries").and_then(Value::as_u64), Some(3));
    assert_eq!(parsed.get("matched_count").and_then(Value::as_u64), Some(2));
    assert_eq!(
        parsed.get("orphaned_count").and_then(Value::as_u64),
        Some(1)
    );
    assert_eq!(parsed.get("pruned").and_then(Value::as_bool), Some(false));
}

#[test]
fn baseline_audit_native_prune_and_noop() {
    let (dir, baseline_path, _, live_fp, _, orphan_fp) = setup_native_fixture("prune");

    let pruned = run_cli(&[
        "baseline",
        "audit",
        &dir.path().to_string_lossy(),
        "--format",
        "json",
        "--prune",
    ]);
    assert_eq!(pruned.status.code(), Some(0));
    let pruned_json: Value = serde_json::from_slice(&pruned.stdout).unwrap_or(Value::Null);
    assert_eq!(
        pruned_json.get("pruned").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        pruned_json.get("pruned_count").and_then(Value::as_u64),
        Some(1)
    );
    let updated_raw = fs::read_to_string(&baseline_path).unwrap_or_default();
    assert!(!updated_raw.contains(&orphan_fp));
    assert!(updated_raw.contains(&live_fp));

    let clean = run_cli(&["baseline", "audit", &dir.path().to_string_lossy()]);
    assert_eq!(clean.status.code(), Some(0));
    assert_eq!(clean.stdout.len(), 0);
    assert!(!String::from_utf8_lossy(&clean.stderr).contains("read-only; pass --prune"));
    let noop_prune = run_cli(&[
        "baseline",
        "audit",
        &dir.path().to_string_lossy(),
        "--prune",
    ]);
    assert_eq!(noop_prune.status.code(), Some(0));
    assert_eq!(
        fs::read_to_string(&baseline_path).unwrap_or_default(),
        updated_raw
    );
}

#[test]
fn baseline_audit_openvex_prune_and_custom_rules() {
    let dir = TempDir::new("openvex");
    assert!(
        fs::write(
            dir.path().join("mod.py"),
            "import hashlib\nhashlib.md5(b'x')\n"
        )
        .is_ok()
    );
    let rule_path = dir.path().join("custom.yaml");
    assert!(
        fs::write(
            &rule_path,
            "id: ORG-PY-001\nlicense: Apache-2.0\nengine: sast\nlanguages: [python]\nseverity: high\nconfidence: high\ncwe: CWE-327\nmessage: \"md5 banned\"\nremediation: \"use sha256\"\nquery: |\n  (call function: (attribute attribute: (identifier) @f) @finding (#eq? @f \"md5\"))\n"
        )
        .is_ok()
    );
    let scan = run_cli(&[
        "scan",
        &dir.path().to_string_lossy(),
        "--rules",
        &rule_path.to_string_lossy(),
        "--format",
        "json",
    ]);
    let findings: Vec<Value> = serde_json::from_slice(&scan.stdout).unwrap_or_default();
    let custom_fp = findings
        .iter()
        .find(|f| f.get("rule_id").and_then(Value::as_str) == Some("ORG-PY-001"))
        .and_then(|f| f.get("fingerprint"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    assert_eq!(custom_fp.len(), 64);

    let vex_path = dir.path().join("triage.openvex.json");
    let vex_raw = format!(
        r#"{{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "https://example.org/vex/1",
  "author": "appsec",
  "role": "reviewer",
  "timestamp": "2026-01-01T00:00:00Z",
  "version": 1,
  "tooling": "uirapia",
  "statements": [
    {{
      "vulnerability": {{ "name": "ORG-PY-001" }},
      "status": "not_affected",
      "status_notes": "accepted (uirapia fingerprint: {custom_fp})"
    }},
    {{
      "vulnerability": {{ "name": "CVE-2099-9999" }},
      "products": [{{ "@id": "pkg:npm/gone@1.0.0" }}],
      "status": "fixed"
    }}
  ]
}}
"#
    );
    assert!(fs::write(&vex_path, vex_raw).is_ok());

    let ro = run_cli(&[
        "baseline",
        "audit",
        &dir.path().to_string_lossy(),
        "--baseline",
        &vex_path.to_string_lossy(),
        "--rules",
        &rule_path.to_string_lossy(),
    ]);
    assert_eq!(ro.status.code(), Some(1));
    let ro_out = String::from_utf8_lossy(&ro.stdout);
    assert!(ro_out.contains("CVE-2099-9999"));
    assert!(ro_out.contains("pkg:npm/gone@1.0.0"));

    let pruned = run_cli(&[
        "baseline",
        "audit",
        &dir.path().to_string_lossy(),
        "--baseline",
        &vex_path.to_string_lossy(),
        "--rules",
        &rule_path.to_string_lossy(),
        "--prune",
    ]);
    assert_eq!(pruned.status.code(), Some(0));
    let doc: Value = serde_json::from_str(&fs::read_to_string(&vex_path).unwrap_or_default())
        .unwrap_or(Value::Null);
    assert_eq!(doc.get("version").and_then(Value::as_u64), Some(2));
    assert_eq!(doc.get("author").and_then(Value::as_str), Some("appsec"));
    let stmts = doc.get("statements").and_then(Value::as_array);
    assert_eq!(stmts.map(Vec::len), Some(1));
}

#[test]
fn baseline_audit_honors_custom_advisory_db() {
    let dir = TempDir::new("advisory");
    assert!(
        fs::write(
            dir.path().join("Cargo.lock"),
            "version = 3\n\n[[package]]\nname = \"demo-crate\"\nversion = \"1.0.0\"\n"
        )
        .is_ok()
    );
    let adv_path = dir.path().join("custom-adv.json");
    assert!(
        fs::write(
            &adv_path,
            r#"[{"package":"demo-crate","ecosystem":"cargo","fixed_version":"2.0.0","cve":"CVE-2099-4242","severity":"high","summary":"synthetic"}]"#
        )
        .is_ok()
    );
    let vex_path = dir.path().join("adv.openvex.json");
    assert!(
        fs::write(
            &vex_path,
            r#"{"@context":"https://openvex.dev/ns/v0.2.0","statements":[{"vulnerability":{"name":"CVE-2099-4242"},"products":[{"@id":"pkg:cargo/demo-crate@1.0.0"}],"status":"not_affected","justification":"vulnerable_code_not_in_execute_path"}]}"#
        )
        .is_ok()
    );
    let res = run_cli(&[
        "baseline",
        "audit",
        &dir.path().to_string_lossy(),
        "--baseline",
        &vex_path.to_string_lossy(),
        "--advisory-db",
        &adv_path.to_string_lossy(),
    ]);
    assert_eq!(res.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&res.stderr).contains("1 total, 1 matched, 0 orphaned"));
}

#[test]
fn baseline_audit_fail_closed_errors_help_and_completions() {
    let dir = TempDir::new("errors");
    let missing = dir.path().join("missing.json");
    let out_missing = run_cli(&[
        "baseline",
        "audit",
        &dir.path().to_string_lossy(),
        "--baseline",
        &missing.to_string_lossy(),
    ]);
    assert_eq!(out_missing.status.code(), Some(2));
    assert_eq!(out_missing.stdout.len(), 0);

    let corrupt = dir.path().join("corrupt.json");
    assert!(fs::write(&corrupt, "{bad json").is_ok());
    let out_corrupt = run_cli(&[
        "baseline",
        "audit",
        &dir.path().to_string_lossy(),
        "--baseline",
        &corrupt.to_string_lossy(),
    ]);
    assert_eq!(out_corrupt.status.code(), Some(2));
    assert_eq!(out_corrupt.stdout.len(), 0);

    #[cfg(unix)]
    {
        let real = dir.path().join("real.json");
        let link = dir.path().join("link.json");
        assert!(fs::write(&real, r#"{"entries":[]}"#).is_ok());
        assert!(std::os::unix::fs::symlink(&real, &link).is_ok());
        let out_sym = run_cli(&[
            "baseline",
            "audit",
            &dir.path().to_string_lossy(),
            "--baseline",
            &link.to_string_lossy(),
            "--prune",
        ]);
        assert_eq!(out_sym.status.code(), Some(2));
        assert_eq!(out_sym.stdout.len(), 0);
        assert_eq!(
            fs::read_to_string(&real).unwrap_or_default(),
            r#"{"entries":[]}"#
        );
    }

    assert_eq!(run_cli(&["help", "baseline"]).status.code(), Some(0));
    assert_eq!(
        run_cli(&["help", "baseline", "audit"]).status.code(),
        Some(0)
    );
    assert_eq!(run_cli(&["baseline", "unknown"]).status.code(), Some(2));
    assert_eq!(
        run_cli(&["baseline", "audit", "--bad-flag"]).status.code(),
        Some(2)
    );
    let comp = run_cli(&["completions", "bash"]);
    assert_eq!(comp.status.code(), Some(0));
    let comp_txt = String::from_utf8_lossy(&comp.stdout);
    assert!(comp_txt.contains("baseline"));
    assert!(comp_txt.contains("audit"));
}
