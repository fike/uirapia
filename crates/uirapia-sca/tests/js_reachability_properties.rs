// SPDX-License-Identifier: Apache-2.0

//! Property-based invariants for anchored `JavaScript`/`TypeScript` import reachability (`#83`).

use std::collections::BTreeSet;
use std::path::PathBuf;

use proptest::prelude::*;
use uirapia_core::{LineIndex, ScannedFile};
use uirapia_sca::{fuzz_js_ts_imports, record_file_imports};

fn collect_ts_imports(content: &str) -> BTreeSet<String> {
    let file = ScannedFile {
        abs_path: PathBuf::from("src/app.ts"),
        rel_path: PathBuf::from("src/app.ts"),
        content: content.to_string(),
        line_index: LineIndex::lazy(),
    };
    let mut imported = BTreeSet::new();
    record_file_imports(&file, &mut imported);
    imported
}

proptest! {
    #[test]
    fn prop_prose_calls_with_from_or_import_never_mark_packages_reachable(
        prose in "[a-zA-Z0-9 _.:,-]{0,24}",
        pkg in "[a-z][a-z0-9-]{1,14}",
    ) {
        let code = format!(
            "const a = renderNotice(\"{prose} from {prose}\", \"{pkg}\");\n\
             const b = new Error(\"Cannot import {prose}: \" + '{pkg}');\n\
             const c = {{ import: \"{pkg}\", from: \"{pkg}\" }};\n\
             const d = helper.require(\"{pkg}\");\n"
        );
        let imported = collect_ts_imports(&code);
        prop_assert_eq!(imported.len(), 0);
    }

    #[test]
    fn prop_anchored_esm_cjs_and_multiline_imports_always_emit_package(
        scope in prop::option::of("[a-z][a-z0-9-]{1,8}"),
        pkg in "[a-z][a-z0-9-]{1,12}",
        subpath in prop::option::of("[a-z][a-z0-9/]{1,10}"),
        kind in 0u8..6u8,
    ) {
        let base_spec = match &scope {
            Some(s) => format!("@{s}/{pkg}"),
            None => pkg.clone(),
        };
        let full_spec = match &subpath {
            Some(sub) => format!("{base_spec}/{sub}"),
            None => base_spec.clone(),
        };
        let stmt = match kind {
            0 => format!("import {{\n  alpha,\n  beta,\n}} from \"{full_spec}\";\n"),
            1 => format!("import '{full_spec}';\n"),
            2 => format!("export * from \"{full_spec}\";\n"),
            3 => format!("const m = await import(\"{full_spec}\", {{ with: {{ type: \"json\" }} }});\n"),
            4 => format!("const c = require(\"{full_spec}\");\n"),
            _ => format!("const r = require.resolve(\"{full_spec}\");\n"),
        };
        let imported = collect_ts_imports(&stmt);
        let expected_unscoped = pkg.replace('-', "_");
        prop_assert!(imported.contains(&expected_unscoped));
        if let Some(s) = &scope {
            let expected_scoped = format!("@{}/{}", s.replace('-', "_"), expected_unscoped);
            prop_assert!(imported.contains(&expected_scoped));
        }
    }

    #[test]
    fn prop_js_ts_import_scanner_never_panics_on_arbitrary_input(raw in ".*") {
        fuzz_js_ts_imports(&raw);
    }
}
