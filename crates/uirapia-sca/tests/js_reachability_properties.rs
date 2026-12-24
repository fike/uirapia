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
    fn prop_rbrace_jsx_and_postfix_division_never_misparsed(
        pkg in "[a-z][a-z0-9-]{1,12}",
    ) {
        let fp_src = format!(
            "const v = <p>{{count}} import items from \"{pkg}\"</p>;\n\
             if (ok) {{ run(); }} /import \"{pkg}\"/g.test(s);\n\
             const ok = n < /require(\"{pkg}\")/.source.length;\n\
             export default /require(\"{pkg}\")/;\n"
        );
        prop_assert_eq!(collect_ts_imports(&fp_src).len(), 0);

        let fn_src = format!(
            "const a = count++ / total; const x = require(\"{pkg}\");\n\
             const b = value! / total; const y = require(\"{pkg}\");\n\
             const c = obj.return / 2; const z = require(\"{pkg}\");\n\
             const d = {{ k: 1 }} / 2; const w = require(\"{pkg}\");\n"
        );
        let expected = pkg.replace('-', "_");
        prop_assert!(collect_ts_imports(&fn_src).contains(&expected));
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
        if let Some(s) = &scope {
            let expected_scoped = format!("@{}/{}", s.replace('-', "_"), expected_unscoped);
            prop_assert!(imported.contains(&expected_scoped));
            prop_assert!(!imported.contains(&expected_unscoped));
        } else {
            prop_assert!(imported.contains(&expected_unscoped));
        }
    }

    #[test]
    fn prop_ts_return_types_asi_and_condition_parens_never_drop_or_fp(
        pkg in "[a-z][a-z0-9-]{1,12}",
    ) {
        let ok_src = format!(
            "function fn_{pkg_id}(): void {{}} import \"{pkg}\";\n\
             if (ready) /a`b/.test(s); require(\"{pkg}\");\n\
             const el = <$Box>x</$Box>;\n",
            pkg_id = pkg.replace('-', "_"),
        );
        let expected = pkg.replace('-', "_");
        prop_assert!(collect_ts_imports(&ok_src).contains(&expected));

        let fp_src = format!(
            "if (ready) !/require(\"{pkg}\")/.test(s);\n\
             function fn(): number {{}} /require(\"{pkg}\")/.test(s);\n\
             const z = prevVal\n!/require(\"{pkg}\")/.test(s);\n"
        );
        prop_assert_eq!(collect_ts_imports(&fp_src).len(), 0);
    }

    #[test]
    fn prop_js_ts_import_scanner_never_panics_on_arbitrary_input(raw in ".*") {
        fuzz_js_ts_imports(&raw);
    }
}
