#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Stdlib-only reliability unit tests for scripts/bench/run_benchmarks.py (#434)."""

from __future__ import annotations

import importlib.util
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock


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


class TestBenchHarnessReliability(unittest.TestCase):
    def test_extract_stderr_tail_strips_time_footer_and_takes_last_lines(self) -> None:
        raw = "\n".join(
            [f"err-{i}" for i in range(15)]
            + [
                "\tCommand being timed: \"tool\"",
                "\tMaximum resident set size (kbytes): 1234",
            ]
        )
        tail = bench.extract_stderr_tail(raw, max_lines=5)
        self.assertEqual(tail, "\n".join(f"err-{i}" for i in range(10, 15)))

    def test_run_checked_succeeds_and_raises_with_stderr_tail_on_failure(self) -> None:
        ok = bench.run_checked([sys.executable, "-c", "print('ok')"], label="ok-check")
        self.assertEqual(ok.returncode, 0)
        with self.assertRaises(RuntimeError) as ctx:
            bench.run_checked(
                [sys.executable, "-c", "import sys; sys.stderr.write('boom\\n'); sys.exit(4)"],
                label="fail-check",
            )
        self.assertIn("fail-check", str(ctx.exception))
        self.assertIn("boom", str(ctx.exception))

    def test_run_timed_sets_lc_all_c_and_fails_when_rss_missing(self) -> None:
        fake_proc = mock.Mock(returncode=0, stdout="", stderr="no rss line here\n")
        with mock.patch.object(bench.subprocess, "run", return_value=fake_proc) as run_mock:
            with self.assertRaises(RuntimeError):
                bench.run_timed(["dummy"], runs=1, warmup=0)
            self.assertEqual(run_mock.call_args.kwargs["env"]["LC_ALL"], "C")

    def test_run_timed_stdout_to_file_preserves_existing_file_on_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_file = Path(td) / "report.jsonl"
            out_file.write_text("prior-good-output\n", encoding="utf-8")
            script = "import sys; sys.stdout.write('partial'); sys.stderr.write('bad\\n'); sys.exit(2)"
            res = bench.run_timed_stdout_to_file(
                [sys.executable, "-c", script],
                out_file,
                runs=1,
                warmup=0,
                allowed_rcs=(0,),
            )
            self.assertFalse(res["ok"])
            self.assertIn("bad", res["stderr_tail"])
            self.assertEqual(out_file.read_text(encoding="utf-8"), "prior-good-output\n")
            self.assertFalse(out_file.with_suffix(out_file.suffix + ".tmp").exists())

    def test_oci_fixture_slug_avoids_stem_collisions(self) -> None:
        k1 = "case-a/config.json"
        k2 = "case-b/config.json"
        self.assertNotEqual(bench.oci_fixture_slug(k1), bench.oci_fixture_slug(k2))
        self.assertEqual(bench.oci_fixture_slug(k1), "case-a__config")
        self.assertEqual(bench.oci_fixture_slug(k2), "case-b__config")

    def test_is_advisory_cache_fresh_respects_ttl_and_force_refresh(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cache = Path(td) / "adv.json"
            self.assertFalse(bench.is_advisory_cache_fresh(cache, 24.0, False))
            cache.write_text("[]\n", encoding="utf-8")
            self.assertTrue(bench.is_advisory_cache_fresh(cache, 24.0, False))
            self.assertFalse(bench.is_advisory_cache_fresh(cache, 24.0, True))
            old = time.time() - 48 * 3600
            os.utime(cache, (old, old))
            self.assertFalse(bench.is_advisory_cache_fresh(cache, 24.0, False))

    def test_generate_custom_yaml_rules_supports_both_modes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            skip_dir = Path(td) / "skip"
            ast_dir = Path(td) / "ast"
            bench.generate_custom_yaml_rules(skip_dir, 4, mode="prefilter_skipped")
            bench.generate_custom_yaml_rules(ast_dir, 4, mode="ast_evaluated")
            self.assertIn(
                'prefilters: ["bench_never_exists_001"]',
                (skip_dir / "CUSTOM-BENCH-001.yaml").read_text(encoding="utf-8"),
            )
            self.assertIn(
                'prefilters: ["fn"]',
                (ast_dir / "CUSTOM-BENCH-001.yaml").read_text(encoding="utf-8"),
            )
            self.assertIn(
                'prefilters: ["def"]',
                (ast_dir / "CUSTOM-BENCH-002.yaml").read_text(encoding="utf-8"),
            )
            with self.assertRaises(ValueError):
                bench.generate_custom_yaml_rules(Path(td) / "bad", 1, mode="invalid")


if __name__ == "__main__":
    unittest.main()
