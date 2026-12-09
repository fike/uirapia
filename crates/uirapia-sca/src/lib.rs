// SPDX-License-Identifier: Apache-2.0

//! Lockfile parser (`Cargo.lock`, `package-lock.json`, `requirements.txt`, `go.mod`),
//! `OSV`/`EPSS`/`CISA` `KEV` enrichment, and workspace source reachability analyzer.

mod advisories;
mod lockfiles;
mod osv_sync;
mod reachability;

use std::collections::{BTreeSet, HashSet};
use std::path::Path;

use uirapia_core::{
    Confidence, CweId, EngineKind, Finding, RuleMetadata, ScannedFile, Severity,
    compute_fingerprint,
};

pub use advisories::{
    AdvisoryEntry, builtin_advisories, is_version_vulnerable, parse_semver_tuple,
};
pub use lockfiles::is_lockfile_path;
pub use osv_sync::{DEFAULT_OSV_API_URL, OsvSyncReport, sync_osv_advisories};
pub use reachability::record_file_imports;

use advisories::{load_advisories, matches_package};
use lockfiles::{is_lockfile, parse_lockfile};
use reachability::{collect_imported_packages, is_package_reachable};

/// Returns `true` when `file` is a supported lockfile or dependency manifest.
pub fn is_sca_lockfile(file: &ScannedFile) -> bool {
    is_lockfile(file)
}

/// Rule identifier for vulnerable third-party dependencies.
pub const RULE_SCA_VULNERABLE_DEP: &str = "UIRAPIA-SCA-001";

/// Returns the canonical identifier of the `sca` subsystem.
pub const fn subsystem_name() -> &'static str {
    "uirapia-sca"
}

/// Returns built-in `SCA` rule metadata descriptors (`UIRAPIA-SCA-001`, `CWE-1395`).
pub fn builtin_rules() -> Vec<RuleMetadata> {
    vec![RuleMetadata {
        id: RULE_SCA_VULNERABLE_DEP.to_string(),
        engine: EngineKind::Sca,
        languages: vec![
            "rust".to_string(),
            "javascript".to_string(),
            "typescript".to_string(),
            "python".to_string(),
            "go".to_string(),
            "java".to_string(),
            "php".to_string(),
            "c".to_string(),
            "cpp".to_string(),
            "ruby".to_string(),
        ],
        severity: Severity::High,
        confidence: Confidence::High,
        cwe: CweId::new(1395),
        owasp: Some("A06:2021-Vulnerable and Outdated Components".to_string()),
        message: "Dependency version matches a known security advisory (`CWE-1395`).".to_string(),
        remediation:
            "Upgrade the dependency in your manifest/lockfile to at least the patched version."
                .to_string(),
        references: vec![
            "https://cwe.mitre.org/data/definitions/1395.html".to_string(),
            "https://osv.dev/".to_string(),
        ],
    }]
}

fn build_sca_finding(
    file: &ScannedFile,
    dep: &lockfiles::ParsedDependency,
    adv: &AdvisoryEntry,
    reachable: bool,
) -> Finding {
    let confidence = if reachable {
        Confidence::High
    } else {
        Confidence::Low
    };
    let reach_note = if reachable {
        "reachable: imported in workspace sources"
    } else {
        "unreachable: no direct imports found in workspace sources"
    };
    let kev_tag = if adv.kev { " [CISA KEV]" } else { "" };
    let detail = if adv.summary.is_empty() {
        "known vulnerability"
    } else {
        adv.summary.as_str()
    };
    let message = format!(
        "Vulnerable dependency `{}@{}` ({}{kev_tag}: {detail}; upgrade to >= `{}`; {reach_note})",
        dep.name, dep.version, adv.cve, adv.fixed_version
    );
    let remediation = Some(format!(
        "Upgrade `{}` from `{}` to `{}` or newer to remediate {}.",
        dep.name, dep.version, adv.fixed_version, adv.cve
    ));
    let rel = file.rel_path_str();
    let token = format!("{}@{}@{}", dep.name, dep.version, adv.cve);
    let snippet = file.line_index.sanitized_line(&file.content, dep.pos.line);

    Finding {
        rule_id: RULE_SCA_VULNERABLE_DEP.to_string(),
        engine: EngineKind::Sca,
        severity: adv.severity,
        confidence,
        cwe: adv.cwe.or_else(|| CweId::new(1395)),
        owasp: Some("A06:2021-Vulnerable and Outdated Components".to_string()),
        message,
        remediation,
        path: file.rel_path.clone(),
        start: dep.pos,
        end_line: Some(dep.pos.line),
        snippet,
        fingerprint: compute_fingerprint(RULE_SCA_VULNERABLE_DEP, &rel, &token),
        reachable: Some(reachable),
        epss: Some(adv.epss),
        kev: Some(adv.kev),
    }
}

/// Scans `lockfiles` against built-in and optional custom JSON advisories using pre-collected
/// `imported` workspace identifiers (enabling streaming single-pass workspace scans without
/// retaining source file buffers in memory).
pub fn scan_lockfiles_with_imports(
    lockfiles: &[ScannedFile],
    imported: &BTreeSet<String>,
    advisory_db_path: Option<&Path>,
) -> Result<Vec<Finding>, String> {
    let advisories = load_advisories(advisory_db_path)?;
    let mut seen = HashSet::new();
    let mut findings = Vec::new();

    for file in lockfiles {
        if !is_lockfile(file) {
            continue;
        }
        let deps = parse_lockfile(file);
        for dep in &deps {
            for adv in &advisories {
                if matches_package(adv, dep.ecosystem, &dep.name)
                    && is_version_vulnerable(&dep.version, &adv.fixed_version)
                {
                    let reachable = is_package_reachable(&dep.name, imported);
                    let finding = build_sca_finding(file, dep, adv, reachable);
                    if seen.insert(finding.fingerprint.clone()) {
                        findings.push(finding);
                    }
                }
            }
        }
    }
    Ok(findings)
}

/// Scans workspace lockfiles against built-in and optional custom JSON advisories,
/// enriching findings with `EPSS`, `CISA` `KEV`, and source import reachability.
pub fn scan_workspace(
    files: &[ScannedFile],
    advisory_db_path: Option<&Path>,
) -> Result<Vec<Finding>, String> {
    let imported = collect_imported_packages(files);
    scan_lockfiles_with_imports(files, &imported, advisory_db_path)
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::path::PathBuf;

    use tempfile::NamedTempFile;
    use uirapia_core::LineIndex;

    use super::*;

    fn mem_file(rel: &str, content: &str) -> ScannedFile {
        ScannedFile {
            abs_path: PathBuf::from(rel),
            rel_path: PathBuf::from(rel),
            content: content.to_string(),
            line_index: LineIndex::new(content),
        }
    }

    #[test]
    fn semver_tuple_comparison_handles_two_part_and_prerelease_versions() {
        assert_eq!(parse_semver_tuple("4.17.21"), Some((4, 17, 21)));
        assert_eq!(parse_semver_tuple("5.4"), Some((5, 4, 0)));
        assert_eq!(parse_semver_tuple("v3.2.0+incompatible"), Some((3, 2, 0)));
        assert!(is_version_vulnerable("4.17.20", "4.17.21"));
        assert!(!is_version_vulnerable("4.17.21", "4.17.21"));
        assert!(is_version_vulnerable("5.3.1", "5.4"));
        assert!(!is_version_vulnerable("5.4.0", "5.4"));
        assert!(is_version_vulnerable("4.0.0-rc.1", "4.0.0"));
    }

    #[test]
    fn cargo_lock_detects_reachable_openssl_with_exact_line() {
        let lock = "\
# This file is automatically @generated by Cargo.
[[package]]
name = \"serde\"
version = \"1.0.210\"

[[package]]
name = \"openssl\"
version = \"0.10.50\"
";
        let rust_src = "use openssl::ssl::SslConnector;\nfn connect() {}\n";
        let files = vec![
            mem_file("Cargo.lock", lock),
            mem_file("src/tls.rs", rust_src),
        ];
        let res = scan_workspace(&files, None);
        assert!(res.is_ok());
        let findings = res.unwrap_or_default();
        assert_eq!(findings.len(), 1);
        if let Some(f) = findings.first() {
            assert_eq!(f.rule_id, RULE_SCA_VULNERABLE_DEP);
            assert_eq!(f.start.line.get(), 8);
            assert_eq!(f.reachable, Some(true));
            assert_eq!(f.confidence, Confidence::High);
            assert!(f.message.contains("CVE-2023-2650"));
        }
    }

    #[test]
    fn package_lock_marks_unimported_dependency_as_unreachable() {
        let pkg_lock = "{\n\
  \"name\": \"demo\",\n\
  \"packages\": {\n\
    \"\": { \"name\": \"demo\", \"version\": \"1.0.0\" },\n\
    \"node_modules/lodash\": {\n\
      \"version\": \"4.17.20\"\n\
    },\n\
    \"node_modules/axios\": {\n\
      \"version\": \"0.29.0\"\n\
    }\n\
  }\n\
}\n";
        let app_js = "import axios from 'axios';\nexport const client = axios;\n";
        let files = vec![
            mem_file("package-lock.json", pkg_lock),
            mem_file("src/index.ts", app_js),
        ];
        let findings = scan_workspace(&files, None).unwrap_or_default();
        assert_eq!(findings.len(), 1);
        if let Some(f) = findings.first() {
            assert_eq!(f.start.line.get(), 6);
            assert_eq!(f.reachable, Some(false));
            assert_eq!(f.confidence, Confidence::Low);
            assert!(f.message.contains("unreachable"));
        }
    }

    #[test]
    fn requirements_txt_ignores_comments_and_detects_reachable_pyyaml() {
        let reqs = "\
# Production Python pins
# PyYAML==3.10
PyYAML==5.3.1 # inline comment
requests==2.32.0
urllib3==2.0.5
";
        let py_src = "import yaml\ndata = yaml.safe_load('{}')\n";
        let files = vec![
            mem_file("requirements.txt", reqs),
            mem_file("app/loader.py", py_src),
        ];
        let findings = scan_workspace(&files, None).unwrap_or_default();
        assert_eq!(findings.len(), 2);
        let pyyaml = findings.iter().find(|f| f.message.contains("PyYAML"));
        let urllib3 = findings.iter().find(|f| f.message.contains("urllib3"));
        assert!(pyyaml.is_some());
        assert!(urllib3.is_some());
        if let Some(f) = pyyaml {
            assert_eq!(f.start.line.get(), 3);
            assert_eq!(f.reachable, Some(true));
            assert_eq!(f.severity, Severity::Critical);
        }
        if let Some(f) = urllib3 {
            assert_eq!(f.start.line.get(), 5);
            assert_eq!(f.reachable, Some(false));
        }
    }

    #[test]
    fn custom_advisory_json_loads_and_propagates_kev_and_epss() {
        let custom_json = r#"[
          {
            "package": "acme-crypto",
            "ecosystem": "cargo",
            "fixed_version": "2.1.0",
            "cve": "CVE-2026-9999",
            "cwe": "CWE-327",
            "severity": "critical",
            "epss": 0.875,
            "kev": true,
            "summary": "Broken MAC verification"
          }
        ]"#;
        let Ok(mut tmp) = NamedTempFile::new() else {
            return;
        };
        assert!(tmp.write_all(custom_json.as_bytes()).is_ok());
        let lock = "[[package]]\nname = \"acme-crypto\"\nversion = \"2.0.4\"\n";
        let src = "use acme_crypto::verify;\n";
        let files = vec![mem_file("Cargo.lock", lock), mem_file("src/lib.rs", src)];
        let findings = scan_workspace(&files, Some(tmp.path())).unwrap_or_default();
        assert_eq!(findings.len(), 1);
        if let Some(f) = findings.first() {
            assert_eq!(f.kev, Some(true));
            assert_eq!(f.epss, Some(0.875));
            assert_eq!(f.reachable, Some(true));
            assert_eq!(f.cwe, CweId::new(327));
        }
    }

    #[test]
    fn maven_pom_and_gradle_detect_log4shell_with_java_import_reachability() {
        let pom = "\
<project>
  <properties>
    <log4j.version>2.14.1</log4j.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>${log4j.version}</version>
    </dependency>
    <dependency>
      <groupId>org.yaml</groupId>
      <artifactId>snakeyaml</artifactId>
      <version>1.33</version>
    </dependency>
  </dependencies>
</project>
";
        let gradle = "dependencies {\n  runtimeOnly 'org.apache.commons:commons-text:1.9'\n}\n";
        let java_src =
            "package app;\nimport org.apache.logging.log4j.LogManager;\npublic class App {}\n";
        let files = vec![
            mem_file("pom.xml", pom),
            mem_file("sub/build.gradle", gradle),
            mem_file("src/main/java/app/App.java", java_src),
        ];
        let findings = scan_workspace(&files, None).unwrap_or_default();
        assert_eq!(findings.len(), 3);
        let log4j = findings.iter().find(|f| f.message.contains("log4j-core"));
        let snake = findings.iter().find(|f| f.message.contains("snakeyaml"));
        assert!(log4j.is_some());
        assert!(snake.is_some());
        if let Some(f) = log4j {
            assert_eq!(f.start.line.get(), 9);
            assert_eq!(f.reachable, Some(true));
            assert_eq!(f.kev, Some(true));
            assert_eq!(f.severity, Severity::Critical);
        }
        if let Some(f) = snake {
            assert_eq!(f.reachable, Some(false));
        }
    }

    #[test]
    fn composer_lock_detects_kev_ignition_and_guzzle_with_php_use_reachability() {
        let composer = "{\n\
  \"packages\": [\n\
    {\n\
      \"name\": \"guzzlehttp/guzzle\",\n\
      \"version\": \"v7.4.1\"\n\
    }\n\
  ],\n\
  \"packages-dev\": [\n\
    {\n\
      \"name\": \"facade/ignition\",\n\
      \"version\": \"2.5.0\"\n\
    }\n\
  ]\n\
}\n";
        let php_src = "<?php\nnamespace App;\nuse GuzzleHttp\\Client;\n";
        let files = vec![
            mem_file("composer.lock", composer),
            mem_file("src/Http.php", php_src),
        ];
        let findings = scan_workspace(&files, None).unwrap_or_default();
        assert_eq!(findings.len(), 2);
        let guzzle = findings
            .iter()
            .find(|f| f.message.contains("guzzlehttp/guzzle"));
        let ignition = findings
            .iter()
            .find(|f| f.message.contains("facade/ignition"));
        assert!(guzzle.is_some());
        assert!(ignition.is_some());
        if let Some(f) = guzzle {
            assert_eq!(f.start.line.get(), 5);
            assert_eq!(f.reachable, Some(true));
        }
        if let Some(f) = ignition {
            assert_eq!(f.start.line.get(), 11);
            assert_eq!(f.kev, Some(true));
            assert_eq!(f.reachable, Some(false));
        }
    }

    #[test]
    fn conan_and_vcpkg_detect_cpp_advisories_with_header_include_reachability() {
        let conan = "[requires]\nlibwebp/1.3.1\n";
        let vcpkg = "{\n  \"dependencies\": [\n    { \"name\": \"zlib\", \"version>=\": \"1.2.11\" }\n  ]\n}\n";
        let cpp_src = "#include <webp/decode.h>\nint main() { return 0; }\n";
        let files = vec![
            mem_file("conanfile.txt", conan),
            mem_file("vcpkg.json", vcpkg),
            mem_file("src/main.cpp", cpp_src),
        ];
        let findings = scan_workspace(&files, None).unwrap_or_default();
        assert_eq!(findings.len(), 2);
        let webp = findings.iter().find(|f| f.message.contains("libwebp"));
        let zlib = findings.iter().find(|f| f.message.contains("zlib"));
        assert!(webp.is_some());
        assert!(zlib.is_some());
        if let Some(f) = webp {
            assert_eq!(f.kev, Some(true));
            assert_eq!(f.reachable, Some(true));
        }
        if let Some(f) = zlib {
            assert_eq!(f.reachable, Some(false));
        }
    }

    #[test]
    fn gemfile_lock_detects_rails_advisories_with_ruby_reachability() {
        let gemfile_lock = "\
GEM
  remote: https://rubygems.org/
  specs:
    actionpack (6.0.0)
      rack (~> 2.0)
    nokogiri (1.10.4-x86_64-linux)
    nokogiri (1.10.4-arm64-darwin)
    rack (2.2.3.1)
    rubyzip (1.2.3)

PLATFORMS
  ruby
";
        let controller_rb = "\
require 'nokogiri'

class ApplicationController < ActionController::Base
end
";
        let files = vec![
            mem_file("Gemfile.lock", gemfile_lock),
            mem_file("app/controllers/application_controller.rb", controller_rb),
        ];
        let findings = scan_workspace(&files, None).unwrap_or_default();
        assert_eq!(findings.len(), 3);
        let actionpack = findings.iter().find(|f| f.message.contains("actionpack"));
        let nokogiri = findings.iter().find(|f| f.message.contains("nokogiri"));
        let rubyzip = findings.iter().find(|f| f.message.contains("rubyzip"));
        assert!(actionpack.is_some());
        assert!(nokogiri.is_some());
        assert!(rubyzip.is_some());
        if let Some(f) = actionpack {
            assert_eq!(f.start.line.get(), 4);
            assert_eq!(f.reachable, Some(true));
        }
        if let Some(f) = nokogiri {
            assert_eq!(f.start.line.get(), 6);
            assert_eq!(f.reachable, Some(true));
        }
        if let Some(f) = rubyzip {
            assert_eq!(f.start.line.get(), 9);
            assert_eq!(f.reachable, Some(false));
        }
    }
}
