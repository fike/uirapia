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

    for manifest in manifests:
        data = json.loads(manifest.read_text(encoding="utf-8"))
        assert data.get("license") == "Apache-2.0", f"{manifest}: missing Apache-2.0 license"
        assert isinstance(data.get("expected_findings"), list), f"{manifest}: invalid findings list"
        for item in data["expected_findings"]:
            target = manifest.parent / item["file"]
            assert target.exists(), f"{manifest}: referenced fixture missing: {target}"
            assert int(item["line"]) >= 1, f"{manifest}: line must be >= 1"
            assert str(item["cwe"]).startswith("CWE-"), f"{manifest}: invalid CWE"

    print(f"Validated {len(manifests)} corpus ground-truth manifest(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
