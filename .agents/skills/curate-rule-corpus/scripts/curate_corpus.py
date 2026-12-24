#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Validates ground-truth expected.findings.json manifests under testdata/corpus/."""

import json
import pathlib
import sys


def main() -> int:
    repo_root = pathlib.Path(__file__).resolve().parents[4]
    corpus_dir = repo_root / "testdata" / "corpus"
    if not corpus_dir.exists():
        print(f"corpus directory not found: {corpus_dir}", file=sys.stderr)
        return 1

    manifests = sorted(corpus_dir.rglob("expected.findings.json"))
    if not manifests:
        print("no expected.findings.json manifests found", file=sys.stderr)
        return 1

    valid_severities = {"info", "low", "medium", "high", "critical"}
    for manifest in manifests:
        data = json.loads(manifest.read_text(encoding="utf-8"))
        assert data.get("license") == "Apache-2.0", f"{manifest}: missing Apache-2.0 license"
        assert isinstance(data.get("expected_findings"), list), f"{manifest}: invalid findings list"
        for item in data["expected_findings"]:
            target = manifest.parent / item["file"]
            assert target.exists(), f"{manifest}: referenced fixture missing: {target}"
            rule_id = str(item.get("rule_id", ""))
            assert rule_id.startswith("UIRAPIA-"), f"{manifest}: missing/invalid rule_id: {rule_id!r}"
            assert int(item["line"]) >= 1, f"{manifest}: line must be >= 1"
            assert int(item["column"]) >= 1, f"{manifest}: column must be >= 1"
            assert str(item["cwe"]).startswith("CWE-"), f"{manifest}: invalid CWE"
            assert str(item.get("severity", "")).lower() in valid_severities, f"{manifest}: invalid severity"
        for clean in data.get("must_be_clean_files", []):
            clean_path = manifest.parent / clean
            assert clean_path.exists(), f"{manifest}: clean fixture missing: {clean_path}"

    print(f"Validated {len(manifests)} corpus ground-truth manifest(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
