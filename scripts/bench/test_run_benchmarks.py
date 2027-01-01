#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Stdlib-only security unit tests for scripts/bench/run_benchmarks.py (#424)."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import re
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path


def _load_run_benchmarks():
    script_path = Path(__file__).resolve().parent / "run_benchmarks.py"
    spec = importlib.util.spec_from_file_location("run_benchmarks", script_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"failed to load {script_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


bench = _load_run_benchmarks()


def _make_tar(path: Path, entries: list[tuple[str, bytes, bytes]]) -> None:
    with tarfile.open(path, "w") as tf:
        for name, kind, data in entries:
            info = tarfile.TarInfo(name=name)
            info.type = kind
            if kind == tarfile.REGTYPE:
                info.size = len(data)
                info.mode = 0o644
                tf.addfile(info, io.BytesIO(data))
            elif kind == tarfile.SYMTYPE:
                info.linkname = data.decode("utf-8")
                tf.addfile(info)
            else:
                info.mode = 0o755
                tf.addfile(info)


class TestPinningAndTarBounds(unittest.TestCase):
    def test_release_rules_and_oci_pins_are_well_formed(self) -> None:
        hex64 = re.compile(r"^[0-9a-f]{64}$")
        hex40 = re.compile(r"^[0-9a-f]{40}$")
        self.assertRegex(bench.OPENGREP_RULES_COMMIT, hex40)
        for name, spec in bench.COMPETITOR_RELEASES.items():
            self.assertIn("sha256", spec, msg=f"missing sha256 for {name}")
            self.assertRegex(spec["sha256"], hex64, msg=f"bad sha256 for {name}")
        for slug, ref in bench.OCI_IMAGES:
            self.assertIn("@sha256:", ref, msg=f"unpinned OCI image {slug}: {ref}")
            digest = ref.split("@sha256:", 1)[1]
            self.assertRegex(digest, hex64, msg=f"bad OCI digest for {slug}")

    def test_verify_sha256_and_cached_download_reject_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "artifact.bin"
            p.write_bytes(b"trusted-content")
            good = hashlib.sha256(b"trusted-content").hexdigest()
            bad = "0" * 64
            bench.verify_sha256(p, good)
            bench.download_file("https://example.invalid/unused", p, expected_sha256=good)
            with self.assertRaises(RuntimeError):
                bench.verify_sha256(p, bad)
            with self.assertRaises(RuntimeError):
                bench.download_file("https://example.invalid/unused", p, expected_sha256=bad)

    def test_safe_extract_tar_rejects_absolute_and_traversal_before_strip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            abs_tar = root / "abs.tar"
            _make_tar(abs_tar, [("/etc/passwd", tarfile.REGTYPE, b"root")])
            with self.assertRaises(RuntimeError):
                bench.safe_extract_tar(abs_tar, root / "out1", strip_components=1)

            trav_tar = root / "trav.tar"
            _make_tar(trav_tar, [("a/../b/evil", tarfile.REGTYPE, b"x")])
            with self.assertRaises(RuntimeError):
                bench.safe_extract_tar(trav_tar, root / "out2", strip_components=2)

    def test_safe_extract_tar_enforces_member_and_byte_caps(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            many_tar = root / "many.tar"
            _make_tar(
                many_tar,
                [(f"f{i}.txt", tarfile.REGTYPE, b"x") for i in range(4)],
            )
            with self.assertRaises(RuntimeError):
                bench.safe_extract_tar(many_tar, root / "out_many", max_members=3)

            big_tar = root / "big.tar"
            _make_tar(big_tar, [("big.bin", tarfile.REGTYPE, b"a" * 32)])
            with self.assertRaises(RuntimeError):
                bench.safe_extract_tar(big_tar, root / "out_big", max_member_bytes=16)
            self.assertFalse((root / "out_big" / "big.bin").exists())

            total_tar = root / "total.tar"
            _make_tar(
                total_tar,
                [
                    ("a.bin", tarfile.REGTYPE, b"a" * 10),
                    ("b.bin", tarfile.REGTYPE, b"b" * 10),
                ],
            )
            with self.assertRaises(RuntimeError):
                bench.safe_extract_tar(total_tar, root / "out_total", max_total_bytes=16)
            self.assertFalse((root / "out_total" / "b.bin").exists())

    def test_safe_extract_tar_extracts_valid_regular_file_and_skips_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ok_tar = root / "ok.tar"
            _make_tar(
                ok_tar,
                [
                    ("./pkg/tool", tarfile.REGTYPE, b"bin"),
                    ("./pkg/link", tarfile.SYMTYPE, b"/etc/passwd"),
                ],
            )
            out = root / "out"
            bench.safe_extract_tar(ok_tar, out, strip_components=1)
            self.assertEqual((out / "tool").read_bytes(), b"bin")
            self.assertFalse((out / "link").exists())

    def test_opengrep_clean_rules_dir_skips_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            rules = work / "opengrep-rules"
            lang = rules / "python"
            lang.mkdir(parents=True)
            (lang / "rule.yaml").write_text("rules: []\n", encoding="utf-8")
            outside = work / "outside.yaml"
            outside.write_text("secret: no\n", encoding="utf-8")
            (lang / "link.yaml").symlink_to(outside)
            outside_dir = work / "outside-dir"
            outside_dir.mkdir()
            (outside_dir / "bad.yaml").write_text("rules: []\n", encoding="utf-8")
            (lang / "linked-dir").symlink_to(outside_dir)
            (rules / "linked-top").symlink_to(outside_dir)

            cleaned = bench.opengrep_clean_rules_dir(work)
            self.assertTrue((cleaned / "python" / "rule.yaml").is_file())
            self.assertFalse((cleaned / "python" / "link.yaml").exists())
            self.assertFalse((cleaned / "python" / "linked-dir").exists())
            self.assertFalse((cleaned / "linked-top").exists())

    def test_read_bounded_tar_member_enforces_limit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tar_p = Path(td) / "img.tar"
            _make_tar(tar_p, [("manifest.json", tarfile.REGTYPE, b'[{"Layers":["a"]}]')])
            with tarfile.open(tar_p, "r") as tf:
                self.assertEqual(
                    bench.read_bounded_tar_member(tf, "manifest.json", 64),
                    b'[{"Layers":["a"]}]',
                )
                self.assertIsNone(bench.read_bounded_tar_member(tf, "missing.json", 64))
                with self.assertRaises(RuntimeError):
                    bench.read_bounded_tar_member(tf, "manifest.json", 4)


if __name__ == "__main__":
    unittest.main()
