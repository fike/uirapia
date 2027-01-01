#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Reproducible empirical benchmark harness for Uirapia v0.4.0.

Measures wall-clock latency, peak resident memory (Max RSS via `/usr/bin/time -v`),
binary footprint, ground-truth corpus detection/false-positive precision, real-world
finding breakdowns, mega-repository scaling, streaming OCI image scanning, and
v0.4.0 feature micro-benchmarks (cold-start, --diff, SCA Reachability + SSVC v2.1,
CycloneDX 1.6 SBOM/AIBOM/OmniBOR, --git-history, --rules O(F+R), and attack chains).

Security hygiene:
- Stdlib-only Python 3 (zero third-party dependencies).
- Explicit argv arrays passed to subprocess.run (never shell=True).
- No eval/exec/pickle/dynamic code execution.
- Uses real-disk /var/tmp/uirapia-bench-work by default (not RAM-backed /tmp).
"""

from __future__ import annotations

import argparse
import collections
import gzip
import hashlib
import io
import json
import os
import platform
import re
import shutil
import stat
import statistics
import struct
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request
from pathlib import Path, PurePosixPath
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_WORK_DIR = Path("/var/tmp/uirapia-bench-work")
DEFAULT_UIRAPIA_BIN = REPO_ROOT / "target" / "release" / "uirapia"
DEFAULT_TRIVY_BIN = Path.home() / ".local" / "bin" / "trivy"

COMPETITOR_RELEASES = {
    "opengrep": {
        "version": "v2.2.0",
        "url": "https://github.com/opengrep/opengrep/releases/download/v2.2.0/opengrep_linux_x86",
        "archive": None,
        "binary": "opengrep",
        "sha256": "c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74",
    },
    "gitleaks": {
        "version": "v8.30.1",
        "url": "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz",
        "archive": "tar.gz",
        "binary": "gitleaks",
        "sha256": "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
    },
    "osv-scanner": {
        "version": "v2.8.1",
        "url": "https://github.com/google/osv-scanner/releases/download/v2.8.1/osv-scanner_linux_amd64",
        "archive": None,
        "binary": "osv-scanner",
        "sha256": "57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f",
    },
    "trufflehog": {
        "version": "v3.101.0",
        "url": "https://github.com/trufflesecurity/trufflehog/releases/download/v3.101.0/trufflehog_3.101.0_linux_amd64.tar.gz",
        "archive": "tar.gz",
        "binary": "trufflehog",
        "sha256": "6e23e5a51c4be627243c31300c3b00f0aa8582d8de691c6be1d0a0b4e4108b67",
    },
    "syft": {
        "version": "v1.58.0",
        "url": "https://github.com/anchore/syft/releases/download/v1.58.0/syft_1.58.0_linux_amd64.tar.gz",
        "archive": "tar.gz",
        "binary": "syft",
        "sha256": "8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8",
    },
}

OPENGREP_RULES_REPO = "https://github.com/opengrep/opengrep-rules.git"
OPENGREP_RULES_COMMIT = "f1d2b562b414783763fd02a6ed2736eaed622efa"

MAX_TAR_MEMBERS = 10_000
MAX_TAR_MEMBER_BYTES = 256 * 1024 * 1024
MAX_TAR_TOTAL_BYTES = 512 * 1024 * 1024
MAX_MANIFEST_JSON_BYTES = 16 * 1024 * 1024

FLAGSHIP_REPOS = [
    ("django", "django/django", "refs/tags/6.0", "6.0"),
    ("nest", "nestjs/nest", "refs/tags/v11.1.11", "v11.1.11"),
    ("prometheus", "prometheus/prometheus", "refs/tags/v3.8.1", "v3.8.1"),
    ("uv", "astral-sh/uv", "refs/tags/0.9.21", "0.9.21"),
    ("spring-boot", "spring-projects/spring-boot", "refs/tags/v4.0.1", "v4.0.1"),
    ("laravel", "laravel/framework", "refs/tags/v12.44.0", "v12.44.0"),
    ("curl", "curl/curl", "refs/tags/curl-8_17_0", "curl-8_17_0"),
    ("mastodon", "mastodon/mastodon", "refs/tags/v4.5.3", "v4.5.3"),
]

EXTRA_FLAGSHIP = [
    ("bitcoin", "bitcoin/bitcoin", "refs/tags/v30.0", "v30.0"),
]

MODERN_REPOS = [
    (
        "microservices-demo",
        "GoogleCloudPlatform/microservices-demo",
        "refs/tags/v0.10.8",
        "v0.10.8",
    ),
    ("mcp-servers", "modelcontextprotocol/servers", "refs/tags/v2.10.0", "v2.10.0"),
    ("elysia", "elysiajs/elysia", "refs/tags/1.4.34", "1.4.34"),
    ("hono", "honojs/hono", "refs/tags/v5.0.6", "v5.0.6"),
]

MEGA_REPOS = [
    ("postgres-rel12", "postgres/postgres", "refs/tags/REL_12_0", "REL_12_0"),
    ("postgres-rel19", "postgres/postgres", "ae32e8800e6d", "REL_19_0/ae32e88"),
    ("k8s-v1.22", "kubernetes/kubernetes", "refs/tags/v1.22.0", "v1.22.0"),
    ("k8s-b63bb470", "kubernetes/kubernetes", "b63bb470f728", "HEAD/b63bb470"),
    ("linux-v5.10", "torvalds/linux", "refs/tags/v5.10", "v5.10"),
    ("linux-b3b75d4f1", "torvalds/linux", "b3b75d4f18c4", "HEAD/b3b75d4f1"),
]

OCI_IMAGES = [
    (
        "alpine-3.20",
        "alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc",
    ),
    (
        "python-3.13-slim",
        "python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f",
    ),
    (
        "node-24-slim",
        "node:24-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202",
    ),
    (
        "node-24-bookworm",
        "node:24-bookworm@sha256:94e2ee3f505eff24c7ce2b866a6df9285f9652c42c9beefd1070ec3effc13e1f",
    ),
]

RSS_RE = re.compile(r"Maximum resident set size \(kbytes\):\s*(\d+)")
SCANNED_FILES_RE = re.compile(r"scanned\s+(\d+)\s+file\(s\)")
TIME_BIN = "/usr/bin/time"
USER_AGENT = "uirapia-bench/0.4.0"


def log(msg: str) -> None:
    print(f"[bench] {msg}", flush=True)


def save_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(path)


def load_json(path: Path, default: Any = None) -> Any:
    if not path.is_file():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def verify_sha256(path: Path, expected_sha256: str) -> None:
    expected = expected_sha256.strip().lower()
    actual = sha256_file(path)
    if actual != expected:
        raise RuntimeError(
            f"SHA-256 mismatch for {path}: expected {expected}, got {actual}"
        )


def download_file(url: str, dest: Path, expected_sha256: str | None = None) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.is_file() and dest.stat().st_size > 0:
        if expected_sha256 is not None:
            verify_sha256(dest, expected_sha256)
        return
    tmp = dest.with_suffix(dest.suffix + ".part")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    log(f"Downloading {url} -> {dest}")
    h = hashlib.sha256()
    try:
        with urllib.request.urlopen(req, timeout=300) as resp, tmp.open("wb") as out:
            while chunk := resp.read(1024 * 1024):
                h.update(chunk)
                out.write(chunk)
        if expected_sha256 is not None:
            expected = expected_sha256.strip().lower()
            actual = h.hexdigest()
            if actual != expected:
                raise RuntimeError(
                    f"SHA-256 mismatch downloading {url}: expected {expected}, got {actual}"
                )
        tmp.replace(dest)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _validate_raw_tar_member_name(raw_name: str) -> list[str]:
    if "\x00" in raw_name or "\\" in raw_name or raw_name.startswith("/"):
        raise RuntimeError(f"Unsafe tar member path rejected: {raw_name!r}")
    pure = PurePosixPath(raw_name)
    if pure.is_absolute() or ".." in pure.parts:
        raise RuntimeError(f"Unsafe tar member path rejected: {raw_name!r}")
    return [part for part in pure.parts if part not in ("", ".")]


def read_bounded_tar_member(
    tf: tarfile.TarFile,
    member_name: str,
    max_bytes: int = MAX_MANIFEST_JSON_BYTES,
) -> bytes | None:
    try:
        member = tf.getmember(member_name)
    except KeyError:
        return None
    if not member.isreg():
        raise RuntimeError(f"Tar member {member_name!r} is not a regular file")
    src = tf.extractfile(member)
    if src is None:
        return None
    with src:
        data = src.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise RuntimeError(
            f"Tar member {member_name!r} exceeded byte cap ({max_bytes} bytes)"
        )
    return data


def _sha256_tar_binary_member(
    arc_path: Path,
    binary_name: str,
    max_members: int = MAX_TAR_MEMBERS,
    max_member_bytes: int = MAX_TAR_MEMBER_BYTES,
) -> str:
    member_count = 0
    with tarfile.open(arc_path, "r:*") as tf:
        for member in tf:
            member_count += 1
            if member_count > max_members:
                raise RuntimeError(
                    f"Archive {arc_path} exceeded member limit ({max_members})"
                )
            parts = _validate_raw_tar_member_name(member.name)
            if member.isreg() and parts and parts[-1] == binary_name:
                src = tf.extractfile(member)
                if src is None:
                    continue
                h = hashlib.sha256()
                total = 0
                with src:
                    while chunk := src.read(65536):
                        total += len(chunk)
                        if total > max_member_bytes:
                            raise RuntimeError(
                                f"Archive member {member.name!r} exceeded {max_member_bytes} bytes"
                            )
                        h.update(chunk)
                return h.hexdigest()
    raise RuntimeError(f"Binary {binary_name!r} not found in {arc_path}")


def safe_extract_tar(
    tar_path: Path,
    dest_dir: Path,
    strip_components: int = 0,
    max_members: int = MAX_TAR_MEMBERS,
    max_member_bytes: int = MAX_TAR_MEMBER_BYTES,
    max_total_bytes: int = MAX_TAR_TOTAL_BYTES,
) -> None:
    dest_root = dest_dir.resolve()
    dest_root.mkdir(parents=True, exist_ok=True)
    member_count = 0
    total_bytes = 0
    with tarfile.open(tar_path, "r:*") as tf:
        for member in tf:
            member_count += 1
            if member_count > max_members:
                raise RuntimeError(
                    f"Archive {tar_path} exceeded member limit ({max_members})"
                )
            parts = _validate_raw_tar_member_name(member.name)
            if len(parts) <= strip_components:
                continue
            rel = Path(*parts[strip_components:])
            target = (dest_root / rel).resolve()
            if not target.is_relative_to(dest_root):
                raise RuntimeError(
                    f"Tar member {member.name!r} escapes extraction root {dest_root}"
                )
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isreg():
                target.parent.mkdir(parents=True, exist_ok=True)
                src = tf.extractfile(member)
                if src is not None:
                    member_bytes = 0
                    try:
                        with src, target.open("wb") as out:
                            while chunk := src.read(65536):
                                member_bytes += len(chunk)
                                total_bytes += len(chunk)
                                if member_bytes > max_member_bytes:
                                    raise RuntimeError(
                                        f"Tar member {member.name!r} exceeded member byte limit ({max_member_bytes})"
                                    )
                                if total_bytes > max_total_bytes:
                                    raise RuntimeError(
                                        f"Archive {tar_path} exceeded total extracted byte limit ({max_total_bytes})"
                                    )
                                out.write(chunk)
                    except BaseException:
                        target.unlink(missing_ok=True)
                        raise
                    os.chmod(target, stat.S_IMODE(member.mode) & 0o755)
            # Skip symlinks/hardlinks/devices/FIFOs from untrusted archives.


def make_executable(path: Path) -> None:
    mode = path.stat().st_mode
    os.chmod(path, mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def count_files(root: Path) -> int:
    total = 0
    for _dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d != ".git"]
        total += len(filenames)
    return total


def dir_size_bytes(root: Path) -> int:
    if not root.exists():
        return 0
    total = 0
    for dirpath, _dirnames, filenames in os.walk(root):
        for fn in filenames:
            p = Path(dirpath) / fn
            try:
                total += p.stat().st_size
            except OSError:
                pass
    return total


def host_info() -> dict[str, Any]:
    cpu_model = platform.processor() or "unknown"
    try:
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("model name"):
                cpu_model = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    mem_total_kib = 0
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("MemTotal:"):
                mem_total_kib = int(line.split()[1])
                break
    except OSError:
        pass
    return {
        "hostname": platform.node(),
        "os": platform.platform(),
        "arch": platform.machine(),
        "cpu_model": cpu_model,
        "cpu_threads": os.cpu_count(),
        "ram_gib": round(mem_total_kib / (1024 * 1024), 1),
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def extract_stderr_tail(stderr: str, max_lines: int = 10) -> str:
    body = stderr.split("\tCommand being timed:", 1)[0]
    lines = [ln for ln in body.splitlines() if ln.strip()]
    return "\n".join(lines[-max_lines:])


def run_checked(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 900,
    allowed_rcs: tuple[int, ...] = (0,),
    label: str = "",
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
        timeout=timeout,
        check=False,
    )
    if proc.returncode not in allowed_rcs:
        tail = extract_stderr_tail(proc.stderr)
        desc = f" ({label})" if label else ""
        raise RuntimeError(
            f"Command failed{desc} rc={proc.returncode}: {' '.join(cmd[:6])}"
            + (f"\nstderr:\n{tail}" if tail else "")
        )
    return proc


def is_advisory_cache_fresh(
    path: Path, ttl_hours: float = 24.0, force_refresh: bool = False
) -> bool:
    if force_refresh or not path.is_file() or path.stat().st_size == 0:
        return False
    if ttl_hours <= 0:
        return False
    age_seconds = time.time() - path.stat().st_mtime
    return 0 <= age_seconds < ttl_hours * 3600.0


def oci_fixture_slug(rel_key: str) -> str:
    norm = rel_key.replace("\\", "/").lstrip("/")
    if norm.endswith(".json"):
        norm = norm[:-5]
    return norm.replace("/", "__")


def run_timed(
    cmd: list[str],
    runs: int = 3,
    warmup: int = 1,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 900,
    allowed_rcs: tuple[int, ...] = (0, 1),
) -> dict[str, Any]:
    full_env = os.environ.copy()
    if env:
        full_env.update(env)
    full_env["LC_ALL"] = "C"

    # Warmup run(s)
    for _ in range(warmup):
        t_res = subprocess.run(
            cmd,
            cwd=cwd,
            env=full_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
        )
        if t_res.returncode not in allowed_rcs:
            log(f"WARN warmup rc={t_res.returncode} cmd={' '.join(cmd)}")

    samples: list[dict[str, Any]] = []
    last_stderr = ""
    last_stdout = ""
    last_rc = 0
    for _ in range(runs):
        t0 = time.perf_counter()
        proc = subprocess.run(
            [TIME_BIN, "-v", *cmd],
            cwd=cwd,
            env=full_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        last_rc = proc.returncode
        last_stderr = proc.stderr
        last_stdout = proc.stdout
        m = RSS_RE.search(proc.stderr)
        if m is None and proc.returncode in allowed_rcs:
            tail = extract_stderr_tail(proc.stderr)
            raise RuntimeError(
                f"Failed parsing Max RSS from `{TIME_BIN} -v` for {' '.join(cmd[:6])}"
                + (f"\nstderr:\n{tail}" if tail else "")
            )
        rss_kib = int(m.group(1)) if m else 0
        samples.append(
            {
                "wall_ms": round(elapsed_ms, 2),
                "max_rss_kib": rss_kib,
                "max_rss_mib": round(rss_kib / 1024.0, 2),
                "rc": proc.returncode,
            }
        )

    walls = [s["wall_ms"] for s in samples]
    rsses = [s["max_rss_kib"] for s in samples]
    med_wall = statistics.median(walls)
    med_rss_kib = int(statistics.median(rsses))
    max_rss_kib = max(rsses)
    files_scanned = None
    fm = SCANNED_FILES_RE.search(last_stderr)
    if fm:
        files_scanned = int(fm.group(1))

    ok = all(s["rc"] in allowed_rcs for s in samples)
    if not ok:
        log(f"WARN unexpected rc in {samples} for cmd={' '.join(cmd[:6])}")

    return {
        "cmd": cmd,
        "ok": ok,
        "rc": last_rc,
        "runs": samples,
        "median_wall_ms": round(med_wall, 2),
        "min_wall_ms": round(min(walls), 2),
        "max_wall_ms": round(max(walls), 2),
        "median_rss_kib": med_rss_kib,
        "median_rss_mib": round(med_rss_kib / 1024.0, 2),
        "max_rss_kib": max_rss_kib,
        "max_rss_mib": round(max_rss_kib / 1024.0, 2),
        "files_scanned": files_scanned,
        "stderr_tail": extract_stderr_tail(last_stderr) if not ok else "",
        "stdout_len": len(last_stdout),
    }


def tool_paths(work_dir: Path, uirapia_bin: Path, trivy_bin: Path) -> dict[str, Path]:
    bin_dir = work_dir / "bin"
    return {
        "uirapia": uirapia_bin,
        "trivy": trivy_bin,
        "opengrep": bin_dir / "opengrep",
        "gitleaks": bin_dir / "gitleaks",
        "osv-scanner": bin_dir / "osv-scanner",
        "trufflehog": bin_dir / "trufflehog",
        "syft": bin_dir / "syft",
    }


def suite_tools(work_dir: Path, results_dir: Path, uirapia_bin: Path, trivy_bin: Path) -> None:
    bin_dir = work_dir / "bin"
    dl_dir = work_dir / "downloads"
    bin_dir.mkdir(parents=True, exist_ok=True)
    dl_dir.mkdir(parents=True, exist_ok=True)

    for name, spec in COMPETITOR_RELEASES.items():
        dest_bin = bin_dir / spec["binary"]
        expected_sha = spec["sha256"]
        if spec["archive"] is None:
            download_file(spec["url"], dest_bin, expected_sha256=expected_sha)
            make_executable(dest_bin)
        else:
            arc_path = dl_dir / f"{name}-{spec['version']}.tar.gz"
            download_file(spec["url"], arc_path, expected_sha256=expected_sha)
            if dest_bin.is_file():
                expected_bin_sha = _sha256_tar_binary_member(arc_path, spec["binary"])
                verify_sha256(dest_bin, expected_bin_sha)
            else:
                tmp_ext = dl_dir / f"extract-{name}"
                shutil.rmtree(tmp_ext, ignore_errors=True)
                safe_extract_tar(arc_path, tmp_ext)
                found = None
                for p in tmp_ext.rglob(spec["binary"]):
                    if p.is_file() and not p.is_symlink():
                        found = p
                        break
                if found is None:
                    raise RuntimeError(f"Binary {spec['binary']} not found in {arc_path}")
                shutil.move(str(found), str(dest_bin))
                make_executable(dest_bin)
                shutil.rmtree(tmp_ext, ignore_errors=True)

    # Fetch opengrep-rules at pinned commit SHA
    rules_dir = work_dir / "opengrep-rules"
    if not (rules_dir / ".git").exists():
        log(f"Fetching opengrep/opengrep-rules @ {OPENGREP_RULES_COMMIT}")
        rules_dir.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "-C", str(rules_dir), "init"], check=True)
        subprocess.run(
            ["git", "-C", str(rules_dir), "remote", "add", "origin", OPENGREP_RULES_REPO],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(rules_dir), "fetch", "--depth", "1", "origin", OPENGREP_RULES_COMMIT],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(rules_dir), "checkout", "--detach", "FETCH_HEAD"],
            check=True,
        )
    else:
        head_proc = subprocess.run(
            ["git", "-C", str(rules_dir), "rev-parse", "HEAD"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=True,
        )
        actual_head = head_proc.stdout.strip()
        if actual_head != OPENGREP_RULES_COMMIT:
            raise RuntimeError(
                f"opengrep-rules HEAD mismatch: expected {OPENGREP_RULES_COMMIT}, got {actual_head}"
            )
    clean_rules_dir = opengrep_clean_rules_dir(work_dir)
    og_yaml_count = sum(1 for p in clean_rules_dir.rglob("*") if p.suffix in (".yaml", ".yml"))

    # Warm Trivy DBs (vuln + java)
    log("Warming Trivy vulnerability & Java DBs")
    subprocess.run([str(trivy_bin), "fs", "--download-db-only"], check=True)
    subprocess.run([str(trivy_bin), "fs", "--download-java-db-only"], check=True)

    paths = tool_paths(work_dir, uirapia_bin, trivy_bin)
    versions: dict[str, Any] = {}
    ver_cmds = {
        "uirapia": [str(paths["uirapia"]), "--version"],
        "trivy": [str(paths["trivy"]), "--version"],
        "opengrep": [str(paths["opengrep"]), "--version"],
        "gitleaks": [str(paths["gitleaks"]), "version"],
        "osv-scanner": [str(paths["osv-scanner"]), "--version"],
        "trufflehog": [str(paths["trufflehog"]), "--version"],
        "syft": [str(paths["syft"]), "version"],
    }
    for name, cmd in ver_cmds.items():
        p = paths[name]
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
        size_b = p.stat().st_size if p.is_file() else 0
        lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
        ver_raw = "unknown"
        if lines:
            ver_line = next((ln for ln in lines if ln.lower().startswith("version:")), None)
            ver_raw = ver_line if ver_line else lines[0]
        versions[name] = {
            "path": str(p),
            "version_raw": ver_raw,
            "bytes": size_b,
            "mib": round(size_b / (1024 * 1024), 2),
        }

    trivy_cache_dir = Path.home() / ".cache" / "trivy"
    og_rules_bytes = dir_size_bytes(rules_dir)
    rules_proc = subprocess.run(
        [str(paths["uirapia"]), "rules", "--format", "json"],
        stdout=subprocess.PIPE,
        text=True,
        check=True,
    )
    uirapia_rules = json.loads(rules_proc.stdout)

    meta = {
        "host": host_info(),
        "tools": versions,
        "uirapia_rule_count": len(uirapia_rules),
        "trivy_cache_bytes": dir_size_bytes(trivy_cache_dir),
        "trivy_cache_mib": round(dir_size_bytes(trivy_cache_dir) / (1024 * 1024), 1),
        "opengrep_rules_bytes": og_rules_bytes,
        "opengrep_rules_mib": round(og_rules_bytes / (1024 * 1024), 1),
        "opengrep_rules_yaml_count": og_yaml_count,
    }
    save_json(results_dir / "tools.json", meta)
    log(f"Saved tools metadata to {results_dir / 'tools.json'}")


def fetch_repo_archive(work_dir: Path, slug: str, gh_repo: str, ref: str, subdir: str = "repos") -> Path:
    dest_dir = work_dir / subdir / slug
    marker_dir = work_dir / "markers"
    marker_dir.mkdir(parents=True, exist_ok=True)
    marker = marker_dir / f"{subdir}-{slug}.ok"
    if marker.is_file() and dest_dir.is_dir():
        return dest_dir
    shutil.rmtree(dest_dir, ignore_errors=True)
    if ref.startswith("refs/tags/") and subdir == "repos":
        tag = ref.removeprefix("refs/tags/")
        log(f"Shallow-cloning {gh_repo}@{tag} -> {dest_dir}")
        subprocess.run(
            [
                "git",
                "clone",
                "--depth",
                "1",
                "--branch",
                tag,
                f"https://github.com/{gh_repo}.git",
                str(dest_dir),
            ],
            check=True,
        )
        shutil.rmtree(dest_dir / ".git", ignore_errors=True)
    else:
        arc = work_dir / "downloads" / f"{subdir}-{slug}.tar.gz"
        url = f"https://github.com/{gh_repo}/archive/{ref}.tar.gz"
        download_file(url, arc)
        safe_extract_tar(arc, dest_dir, strip_components=1)
    marker.write_text(f"{gh_repo}@{ref}\n", encoding="utf-8")
    return dest_dir


def suite_fetch(work_dir: Path, results_dir: Path) -> None:
    manifest: dict[str, Any] = {}
    for slug, gh_repo, ref, label in FLAGSHIP_REPOS + EXTRA_FLAGSHIP + MODERN_REPOS:
        d = fetch_repo_archive(work_dir, slug, gh_repo, ref, subdir="repos")
        fc = count_files(d)
        manifest[slug] = {"repo": gh_repo, "ref": ref, "label": label, "files": fc, "path": str(d)}
        log(f"Ready {slug} ({gh_repo}@{label}): {fc} files")

    # Shallow git clone for --git-history benchmarking (250 commits)
    curl_git_dir = work_dir / "repos" / "curl-git-250"
    if not (curl_git_dir / ".git").exists():
        log("Cloning curl/curl (depth 250, curl-8_17_0) for git-history benchmark")
        subprocess.run(
            [
                "git",
                "clone",
                "--depth",
                "250",
                "--branch",
                "curl-8_17_0",
                "https://github.com/curl/curl.git",
                str(curl_git_dir),
            ],
            check=True,
        )
    save_json(results_dir / "repos.json", manifest)


def assemble_pem_template(raw: str) -> str:
    pk_kind = "PRIVATE " + "KEY"
    return (
        raw.replace("{{PEM_BEGIN_ENCRYPTED}}", f"-----BEGIN ENCRYPTED {pk_kind}-----")
        .replace("{{PEM_END_ENCRYPTED}}", f"-----END ENCRYPTED {pk_kind}-----")
        .replace("{{PEM_BEGIN_RSA}}", f"-----BEGIN RSA {pk_kind}-----")
        .replace("{{PEM_END_RSA}}", f"-----END RSA {pk_kind}-----")
    )


def build_minimal_oci_tar(config_bytes: bytes, dest_tar: Path) -> None:
    """Create a valid minimal Docker/OCI save tarball wrapping a single config JSON."""
    dest_tar.parent.mkdir(parents=True, exist_ok=True)
    # Build empty tar layer
    layer_buf = io.BytesIO()
    with tarfile.open(fileobj=layer_buf, mode="w"):
        pass
    layer_bytes = layer_buf.getvalue()
    layer_sha = hashlib.sha256(layer_bytes).hexdigest()

    # Inject missing metadata fields AFTER existing content so original line/col numbers stay intact.
    raw_text = config_bytes.decode("utf-8")
    cfg = json.loads(raw_text)
    extras: list[str] = []
    if "architecture" not in cfg:
        extras.append('"architecture": "amd64"')
    if "os" not in cfg:
        extras.append('"os": "linux"')
    if "rootfs" not in cfg:
        extras.append(json.dumps({"type": "layers", "diff_ids": [f"sha256:{layer_sha}"]}))
        extras[-1] = f'"rootfs": {extras[-1]}'
    if extras:
        rbrace = raw_text.rfind("}")
        if rbrace == -1:
            raise ValueError(f"Invalid OCI config JSON for {dest_tar}")
        prefix = raw_text[:rbrace].rstrip()
        sep = "," if not prefix.endswith("{") else ""
        norm_text = f"{prefix}{sep}\n  " + ",\n  ".join(extras) + "\n}\n"
        norm_cfg = norm_text.encode("utf-8")
    else:
        norm_cfg = config_bytes
    cfg_sha = hashlib.sha256(norm_cfg).hexdigest()
    cfg_name = f"{cfg_sha}.json"
    layer_name = f"{layer_sha}/layer.tar"
    manifest = [
        {
            "Config": cfg_name,
            "RepoTags": [f"bench/{dest_tar.stem}:latest"],
            "Layers": [layer_name],
        }
    ]
    manifest_bytes = (json.dumps(manifest) + "\n").encode("utf-8")

    with tarfile.open(dest_tar, mode="w") as tf:
        for name, data in (
            (cfg_name, norm_cfg),
            (layer_name, layer_bytes),
            ("manifest.json", manifest_bytes),
        ):
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))


def stage_corpus(work_dir: Path) -> tuple[Path, list[dict[str, Any]], dict[str, Path]]:
    corpus_src = REPO_ROOT / "testdata" / "corpus"
    staged = work_dir / "corpus-staged"
    oci_dir = work_dir / "corpus-oci"
    shutil.rmtree(staged, ignore_errors=True)
    shutil.rmtree(oci_dir, ignore_errors=True)
    staged.mkdir(parents=True, exist_ok=True)
    oci_dir.mkdir(parents=True, exist_ok=True)

    manifests: list[dict[str, Any]] = []
    oci_tars: dict[str, Path] = {}
    for mf_path in sorted(corpus_src.rglob("expected.findings.json")):
        mf = json.loads(mf_path.read_text(encoding="utf-8"))
        case_dir = mf_path.parent
        rel_case = case_dir.relative_to(corpus_src)
        scan_mode = mf.get("scan_mode", "fs")
        record = {
            "case": mf["case"],
            "rel_case": rel_case.as_posix(),
            "domain": rel_case.parts[0],
            "scan_mode": scan_mode,
            "expected": [],
            "clean": [],
        }

        if scan_mode == "oci_config":
            for item in mf["expected_findings"]:
                fn = item["file"]
                rel_key = f"{rel_case.as_posix()}/{fn}"
                tar_p = oci_dir / f"{oci_fixture_slug(rel_key)}.tar"
                if rel_key not in oci_tars:
                    build_minimal_oci_tar((case_dir / fn).read_bytes(), tar_p)
                    oci_tars[rel_key] = tar_p
                record["expected"].append({**item, "staged_rel": f"oci/{rel_key}"})
            for fn in mf["must_be_clean_files"]:
                rel_key = f"{rel_case.as_posix()}/{fn}"
                tar_p = oci_dir / f"{oci_fixture_slug(rel_key)}.tar"
                if rel_key not in oci_tars:
                    build_minimal_oci_tar((case_dir / fn).read_bytes(), tar_p)
                    oci_tars[rel_key] = tar_p
                record["clean"].append(f"oci/{rel_key}")
        elif scan_mode == "assembled_pem":
            dst_case = staged / rel_case
            dst_case.mkdir(parents=True, exist_ok=True)
            seen = set()
            for item in mf["expected_findings"]:
                fn = item["file"]
                out_fn = fn[:-5] if fn.endswith(".tmpl") else fn
                if fn not in seen:
                    (dst_case / out_fn).write_text(
                        assemble_pem_template((case_dir / fn).read_text(encoding="utf-8")),
                        encoding="utf-8",
                    )
                    seen.add(fn)
                record["expected"].append(
                    {**item, "staged_rel": (rel_case / out_fn).as_posix()}
                )
            for fn in mf["must_be_clean_files"]:
                out_fn = fn[:-5] if fn.endswith(".tmpl") else fn
                (dst_case / out_fn).write_text(
                    assemble_pem_template((case_dir / fn).read_text(encoding="utf-8")),
                    encoding="utf-8",
                )
                record["clean"].append((rel_case / out_fn).as_posix())
        elif scan_mode == "assembled_lockfile":
            dst_case = staged / rel_case
            for p in sorted(case_dir.rglob("*")):
                if p.is_file() and p.name != "expected.findings.json":
                    rel_f = p.relative_to(case_dir)
                    out_rel = (
                        rel_f.with_name(rel_f.name[:-5])
                        if rel_f.name.endswith(".tmpl")
                        else rel_f
                    )
                    target = dst_case / out_rel
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(p, target)
            for item in mf["expected_findings"]:
                fn = item["file"]
                out_fn = fn[:-5] if fn.endswith(".tmpl") else fn
                record["expected"].append(
                    {**item, "staged_rel": (rel_case / out_fn).as_posix()}
                )
            for fn in mf["must_be_clean_files"]:
                out_fn = fn[:-5] if fn.endswith(".tmpl") else fn
                record["clean"].append((rel_case / out_fn).as_posix())
        else:
            dst_case = staged / rel_case
            for p in sorted(case_dir.rglob("*")):
                if p.is_file() and p.name != "expected.findings.json":
                    rel_f = p.relative_to(case_dir)
                    target = dst_case / rel_f
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(p, target)
            for item in mf["expected_findings"]:
                record["expected"].append(
                    {**item, "staged_rel": (rel_case / item["file"]).as_posix()}
                )
            for fn in mf["must_be_clean_files"]:
                record["clean"].append((rel_case / fn).as_posix())

        manifests.append(record)
    return staged, manifests, oci_tars


def norm_rel(raw_path: str, base_dir: Path) -> str:
    p = raw_path.replace("\\", "/")
    if p.startswith("./"):
        p = p[2:]
    base_s = base_dir.resolve().as_posix().rstrip("/") + "/"
    if p.startswith(base_s):
        p = p[len(base_s) :]
    base_raw = base_dir.as_posix().rstrip("/") + "/"
    if p.startswith(base_raw):
        p = p[len(base_raw) :]
    return p.lstrip("/")


def parse_uirapia_hits(out_path: Path, base_dir: Path) -> dict[str, Any]:
    data = load_json(out_path, [])
    if isinstance(data, dict):
        findings = data.get("findings", [])
    else:
        findings = data
    by_file: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    by_engine: dict[str, int] = collections.Counter()
    by_rule: dict[str, int] = collections.Counter()
    sca_stats = {
        "total": 0,
        "reachable": 0,
        "unreachable": 0,
        "unknown": 0,
        "kev": 0,
        "ssvc": collections.Counter(),
    }
    for f in findings:
        rel = norm_rel(str(f.get("path", f.get("file", ""))), base_dir)
        by_file[rel].append(f)
        eng = str(f.get("engine", "unknown"))
        by_engine[eng] += 1
        rule_id = str(f.get("rule_id", "unknown"))
        by_rule[rule_id] += 1
        if eng == "sca":
            sca_stats["total"] += 1
            reach = f.get("reachable")
            if reach is True:
                sca_stats["reachable"] += 1
            elif reach is False:
                sca_stats["unreachable"] += 1
            else:
                sca_stats["unknown"] += 1
            if f.get("kev") is True:
                sca_stats["kev"] += 1
            ssvc_d = f.get("ssvc_decision")
            if ssvc_d:
                sca_stats["ssvc"][str(ssvc_d)] += 1
    sca_stats["ssvc"] = dict(sca_stats["ssvc"])
    return {
        "total_findings": len(findings),
        "by_engine": dict(by_engine),
        "by_rule": dict(by_rule),
        "by_file": dict(by_file),
        "sca": sca_stats,
    }


def parse_opengrep_hits(out_path: Path, base_dir: Path) -> dict[str, Any]:
    data = load_json(out_path, {})
    results = data.get("results", []) if isinstance(data, dict) else []
    by_file: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    by_rule: dict[str, int] = collections.Counter()
    for r in results:
        rel = norm_rel(str(r.get("path", "")), base_dir)
        by_file[rel].append(r)
        by_rule[str(r.get("check_id", "unknown"))] += 1
    return {
        "total_findings": len(results),
        "by_rule": dict(by_rule),
        "by_file": dict(by_file),
        "errors_count": len(data.get("errors", [])) if isinstance(data, dict) else 0,
    }


def parse_trivy_hits(out_path: Path, base_dir: Path) -> dict[str, Any]:
    data = load_json(out_path, {})
    results = data.get("Results", []) if isinstance(data, dict) and data.get("Results") else []
    by_file: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    vulns = 0
    secrets = 0
    misconfigs = 0
    for r in results:
        rel = norm_rel(str(r.get("Target", "")), base_dir)
        for v in r.get("Vulnerabilities") or []:
            vulns += 1
            by_file[rel].append({"kind": "vuln", "id": v.get("VulnerabilityID"), "pkg": v.get("PkgName")})
        for s in r.get("Secrets") or []:
            secrets += 1
            by_file[rel].append({"kind": "secret", "id": s.get("RuleID")})
        for m in r.get("Misconfigurations") or []:
            if m.get("Status") == "PASS":
                continue
            misconfigs += 1
            by_file[rel].append({"kind": "misconfig", "id": m.get("ID")})
    total = vulns + secrets + misconfigs
    return {
        "total_findings": total,
        "vulns": vulns,
        "secrets": secrets,
        "misconfigs": misconfigs,
        "by_file": dict(by_file),
    }


def parse_gitleaks_hits(out_path: Path, base_dir: Path) -> dict[str, Any]:
    data = load_json(out_path, [])
    items = data if isinstance(data, list) else []
    by_file: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    for item in items:
        rel = norm_rel(str(item.get("File", "")), base_dir)
        by_file[rel].append({"id": item.get("RuleID"), "line": item.get("StartLine")})
    return {"total_findings": len(items), "by_file": dict(by_file)}


def parse_trufflehog_hits(out_path: Path, base_dir: Path) -> dict[str, Any]:
    by_file: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    total = 0
    if out_path.is_file():
        for line in out_path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(obj, dict) or "DetectorName" not in obj:
                continue
            total += 1
            md = obj.get("SourceMetadata", {}).get("Data", {})
            fs_md = md.get("Filesystem", {}) or md.get("Git", {})
            rel = norm_rel(str(fs_md.get("file", "")), base_dir)
            by_file[rel].append({"id": obj.get("DetectorName")})
    return {"total_findings": total, "by_file": dict(by_file)}


def parse_osv_hits(out_path: Path, base_dir: Path) -> dict[str, Any]:
    data = load_json(out_path, {})
    results = data.get("results", []) if isinstance(data, dict) else []
    by_file: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    total = 0
    for r in results:
        rel = norm_rel(str(r.get("source", {}).get("path", "")), base_dir)
        for pkg in r.get("packages") or []:
            pname = pkg.get("package", {}).get("name")
            for v in pkg.get("vulnerabilities") or []:
                total += 1
                by_file[rel].append({"id": v.get("id"), "pkg": pname})
    return {"total_findings": total, "by_file": dict(by_file)}


def opengrep_clean_rules_dir(work_dir: Path) -> Path:
    src = work_dir / "opengrep-rules"
    dst = work_dir / "opengrep-rules-clean"
    excluded = {"stats", "scripts"}
    if dst.exists():
        shutil.rmtree(dst, ignore_errors=True)
    dst.mkdir(parents=True, exist_ok=True)
    for child in sorted(src.iterdir()):
        if child.name.startswith(".") or child.name in excluded or child.is_symlink():
            continue
        if child.is_dir():
            for dirpath, dirnames, filenames in os.walk(child, followlinks=False):
                cur_dir = Path(dirpath)
                rel_dir = cur_dir.relative_to(src)
                target_dir = dst / rel_dir
                target_dir.mkdir(parents=True, exist_ok=True)
                dirnames[:] = [
                    d for d in sorted(dirnames) if not (cur_dir / d).is_symlink()
                ]
                for fn in sorted(filenames):
                    src_file = cur_dir / fn
                    if src_file.is_symlink():
                        continue
                    shutil.copy2(src_file, target_dir / fn)
    return dst


def opengrep_cmd(paths: dict[str, Path], rules_dir: Path, target: Path, out_json: Path) -> list[str]:
    return [
        str(paths["opengrep"]),
        "scan",
        "--config",
        str(rules_dir),
        "--no-git-ignore",
        "--quiet",
        "--json",
        "--output",
        str(out_json),
        str(target),
    ]


def trivy_fs_cmd(paths: dict[str, Path], target: Path, out_json: Path) -> list[str]:
    return [
        str(paths["trivy"]),
        "fs",
        "--offline-scan",
        "--scanners",
        "vuln,secret,misconfig",
        "--skip-db-update",
        "--skip-java-db-update",
        "--no-progress",
        "--quiet",
        "--format",
        "json",
        "--output",
        str(out_json),
        str(target),
    ]


def gitleaks_dir_cmd(paths: dict[str, Path], target: Path, out_json: Path) -> list[str]:
    return [
        str(paths["gitleaks"]),
        "dir",
        str(target),
        "--no-banner",
        "--no-color",
        "--exit-code",
        "0",
        "--report-format",
        "json",
        "--report-path",
        str(out_json),
    ]


def trufflehog_fs_cmd(paths: dict[str, Path], target: Path, out_jsonl: Path) -> list[str]:
    # Wrapper uses shell-free Python invocation via stdout redirect handled by run_timed_to_file
    return [
        str(paths["trufflehog"]),
        "filesystem",
        str(target),
        "--no-verification",
        "--no-update",
        "--json",
    ]


def osv_cmd(paths: dict[str, Path], target: Path, out_json: Path) -> list[str]:
    return [
        str(paths["osv-scanner"]),
        "scan",
        "source",
        "--recursive",
        "--format",
        "json",
        "--output-file",
        str(out_json),
        str(target),
    ]


def run_timed_stdout_to_file(
    cmd: list[str],
    out_file: Path,
    runs: int = 3,
    warmup: int = 1,
    timeout: int = 900,
    allowed_rcs: tuple[int, ...] = (0, 1),
) -> dict[str, Any]:
    out_file.parent.mkdir(parents=True, exist_ok=True)
    full_env = os.environ.copy()
    full_env["LC_ALL"] = "C"
    for _ in range(warmup):
        t_res = subprocess.run(
            cmd,
            env=full_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
        )
        if t_res.returncode not in allowed_rcs:
            log(f"WARN warmup rc={t_res.returncode} cmd={' '.join(cmd[:6])}")

    tmp_file = out_file.with_suffix(out_file.suffix + ".tmp")
    samples: list[dict[str, Any]] = []
    last_stderr = ""
    last_rc = 0
    for _ in range(runs):
        try:
            with tmp_file.open("wb") as fh:
                t0 = time.perf_counter()
                proc = subprocess.run(
                    [TIME_BIN, "-v", *cmd],
                    env=full_env,
                    stdout=fh,
                    stderr=subprocess.PIPE,
                    text=True,
                    errors="replace",
                    timeout=timeout,
                    check=False,
                )
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
            last_rc = proc.returncode
            last_stderr = proc.stderr
            if proc.returncode in allowed_rcs:
                tmp_file.replace(out_file)
            else:
                tmp_file.unlink(missing_ok=True)
        except BaseException:
            tmp_file.unlink(missing_ok=True)
            raise
        m = RSS_RE.search(proc.stderr)
        if m is None and proc.returncode in allowed_rcs:
            tail = extract_stderr_tail(proc.stderr)
            raise RuntimeError(
                f"Failed parsing Max RSS from `{TIME_BIN} -v` for {' '.join(cmd[:6])}"
                + (f"\nstderr:\n{tail}" if tail else "")
            )
        rss_kib = int(m.group(1)) if m else 0
        samples.append(
            {
                "wall_ms": round(elapsed_ms, 2),
                "max_rss_kib": rss_kib,
                "max_rss_mib": round(rss_kib / 1024.0, 2),
                "rc": proc.returncode,
            }
        )
    walls = [s["wall_ms"] for s in samples]
    rsses = [s["max_rss_kib"] for s in samples]
    med_rss_kib = int(statistics.median(rsses))
    ok = all(s["rc"] in allowed_rcs for s in samples)
    if not ok:
        log(f"WARN unexpected rc in {samples} for cmd={' '.join(cmd[:6])}")
    return {
        "cmd": cmd,
        "ok": ok,
        "rc": last_rc,
        "runs": samples,
        "median_wall_ms": round(statistics.median(walls), 2),
        "min_wall_ms": round(min(walls), 2),
        "max_wall_ms": round(max(walls), 2),
        "median_rss_kib": med_rss_kib,
        "median_rss_mib": round(med_rss_kib / 1024.0, 2),
        "max_rss_kib": max(rsses),
        "max_rss_mib": round(max(rsses) / 1024.0, 2),
        "stderr_tail": extract_stderr_tail(last_stderr) if not ok else "",
    }


def evaluate_corpus_scanner(
    manifests: list[dict[str, Any]], by_file: dict[str, list[dict[str, Any]]]
) -> dict[str, Any]:
    total_expected_hits = 0
    total_unsafe_files = 0
    detected_unsafe_files = 0
    exact_hits_uirapia = 0
    total_clean_files = 0
    fp_clean_files = 0
    fp_findings = 0
    by_domain: dict[str, dict[str, int]] = {}
    by_case: dict[str, dict[str, Any]] = {}

    for mf in manifests:
        dom = mf["domain"]
        d_stat = by_domain.setdefault(
            dom,
            {
                "expected_hits": 0,
                "unsafe_files": 0,
                "detected_unsafe_files": 0,
                "clean_files": 0,
                "fp_clean_files": 0,
                "fp_findings": 0,
                "raw_findings_on_unsafe": 0,
            },
        )
        unsafe_files_in_case: dict[str, int] = collections.Counter()
        for item in mf["expected"]:
            unsafe_files_in_case[item["staged_rel"]] += 1
            total_expected_hits += 1
            d_stat["expected_hits"] += 1

        c_det = 0
        c_raw = 0
        for rel, want_n in unsafe_files_in_case.items():
            total_unsafe_files += 1
            d_stat["unsafe_files"] += 1
            got = by_file.get(rel, [])
            if got:
                detected_unsafe_files += 1
                d_stat["detected_unsafe_files"] += 1
                c_det += 1
            exact_hits_uirapia += min(len(got), want_n)
            c_raw += len(got)
            d_stat["raw_findings_on_unsafe"] += len(got)

        c_fp_files = 0
        c_fp_count = 0
        for rel in mf["clean"]:
            total_clean_files += 1
            d_stat["clean_files"] += 1
            got = by_file.get(rel, [])
            if got:
                fp_clean_files += 1
                d_stat["fp_clean_files"] += 1
                fp_findings += len(got)
                d_stat["fp_findings"] += len(got)
                c_fp_files += 1
                c_fp_count += len(got)

        by_case[mf["case"]] = {
            "domain": dom,
            "unsafe_files": len(unsafe_files_in_case),
            "detected_unsafe_files": c_det,
            "raw_findings_on_unsafe": c_raw,
            "clean_files": len(mf["clean"]),
            "fp_clean_files": c_fp_files,
            "fp_findings": c_fp_count,
        }

    denom = detected_unsafe_files + fp_clean_files
    precision = (detected_unsafe_files / denom * 100.0) if denom > 0 else None
    return {
        "total_expected_hits": total_expected_hits,
        "total_unsafe_files": total_unsafe_files,
        "detected_unsafe_files": detected_unsafe_files,
        "recall_unsafe_files_pct": round(detected_unsafe_files / total_unsafe_files * 100.0, 1)
        if total_unsafe_files
        else 0.0,
        "capped_hit_count": exact_hits_uirapia,
        "total_clean_files": total_clean_files,
        "fp_clean_files": fp_clean_files,
        "fp_findings": fp_findings,
        "file_precision_pct": round(precision, 1) if precision is not None else None,
        "by_domain": by_domain,
        "by_case": by_case,
    }


def suite_corpus(
    work_dir: Path,
    results_dir: Path,
    uirapia_bin: Path,
    trivy_bin: Path,
    runs: int,
) -> None:
    paths = tool_paths(work_dir, uirapia_bin, trivy_bin)
    rules_dir = work_dir / "opengrep-rules-clean"
    if not rules_dir.is_dir():
        rules_dir = opengrep_clean_rules_dir(work_dir)
    out_dir = work_dir / "raw" / "corpus"
    out_dir.mkdir(parents=True, exist_ok=True)
    staged, manifests, oci_tars = stage_corpus(work_dir)
    log(f"Staged corpus at {staged} ({len(manifests)} manifests, {len(oci_tars)} OCI tars)")

    results: dict[str, Any] = {"staged_dir": str(staged), "manifests_count": len(manifests), "scanners": {}}

    # Uirapia static staged corpus + OCI tars
    u_out = out_dir / "uirapia.json"
    u_timing = run_timed(
        [str(paths["uirapia"]), "scan", str(staged), "--format", "json", "--output", str(u_out)],
        runs=runs,
        warmup=1,
        allowed_rcs=(0, 1),
    )
    u_parsed = parse_uirapia_hits(u_out, staged)
    u_by_file = dict(u_parsed["by_file"])
    for rel_key, tar_p in oci_tars.items():
        tmp_o = out_dir / f"uirapia-oci-{oci_fixture_slug(rel_key)}.json"
        run_checked(
            [str(paths["uirapia"]), "image", str(tar_p), "--format", "json", "--output", str(tmp_o)],
            allowed_rcs=(0, 1),
            label=f"uirapia image {rel_key}",
        )
        p_o = parse_uirapia_hits(tmp_o, tar_p)
        hits = []
        for lst in p_o["by_file"].values():
            hits.extend(lst)
        if hits:
            u_by_file[f"oci/{rel_key}"] = hits
    results["scanners"]["uirapia"] = {
        "timing": u_timing,
        "total_findings_static": u_parsed["total_findings"],
        "eval": evaluate_corpus_scanner(manifests, u_by_file),
    }
    log(f"corpus uirapia: {results['scanners']['uirapia']['eval']['detected_unsafe_files']}/{results['scanners']['uirapia']['eval']['total_unsafe_files']} unsafe files, {results['scanners']['uirapia']['eval']['fp_clean_files']} FP clean files, {u_timing['median_wall_ms']} ms")

    # Exact Uirapia expected tuple count verification for non-OCI + OCI
    exact_ok = 0
    exact_total = 0
    for mf in manifests:
        want = collections.Counter(
            (item["staged_rel"], item["rule_id"], item["line"], item["column"]) for item in mf["expected"]
        )
        got = collections.Counter()
        for rel, flist in u_by_file.items():
            if not any(it["staged_rel"] == rel for it in mf["expected"]):
                continue
            for f in flist:
                start = f.get("start") if isinstance(f.get("start"), dict) else {}
                line = start.get("line", f.get("line", 0))
                col = start.get("column", f.get("column", 0))
                got[(rel, f.get("rule_id", ""), line, col)] += 1
        exact_total += sum(want.values())
        exact_ok += sum((want & got).values())
    results["scanners"]["uirapia"]["exact_expected_tuples"] = f"{exact_ok}/{exact_total}"

    # OpenGrep
    og_out = out_dir / "opengrep.json"
    og_timing = run_timed(
        opengrep_cmd(paths, rules_dir, staged, og_out),
        runs=runs,
        warmup=1,
        allowed_rcs=(0, 1, 2),
    )
    og_parsed = parse_opengrep_hits(og_out, staged)
    results["scanners"]["opengrep"] = {
        "timing": og_timing,
        "total_findings_static": og_parsed["total_findings"],
        "errors_count": og_parsed["errors_count"],
        "eval": evaluate_corpus_scanner(manifests, og_parsed["by_file"]),
    }
    log(f"corpus opengrep: {results['scanners']['opengrep']['eval']['detected_unsafe_files']}/{results['scanners']['opengrep']['eval']['total_unsafe_files']} unsafe files, {results['scanners']['opengrep']['eval']['fp_clean_files']} FP clean files, {og_timing['median_wall_ms']} ms")

    # Trivy fs + image
    tv_out = out_dir / "trivy.json"
    tv_timing = run_timed(
        trivy_fs_cmd(paths, staged, tv_out),
        runs=runs,
        warmup=1,
        allowed_rcs=(0,),
    )
    tv_parsed = parse_trivy_hits(tv_out, staged)
    tv_by_file = dict(tv_parsed["by_file"])
    for rel_key, tar_p in oci_tars.items():
        tmp_o = out_dir / f"trivy-oci-{oci_fixture_slug(rel_key)}.json"
        run_checked(
            [
                str(paths["trivy"]),
                "image",
                "--input",
                str(tar_p),
                "--scanners",
                "vuln,secret,misconfig",
                "--skip-db-update",
                "--skip-java-db-update",
                "--no-progress",
                "--quiet",
                "--format",
                "json",
                "--output",
                str(tmp_o),
            ],
            allowed_rcs=(0,),
            label=f"trivy image {rel_key}",
        )
        p_o = parse_trivy_hits(tmp_o, tar_p)
        hits = []
        for lst in p_o["by_file"].values():
            hits.extend(lst)
        if hits:
            tv_by_file[f"oci/{rel_key}"] = hits
    results["scanners"]["trivy"] = {
        "timing": tv_timing,
        "total_findings_static": tv_parsed["total_findings"],
        "eval": evaluate_corpus_scanner(manifests, tv_by_file),
    }
    log(f"corpus trivy: {results['scanners']['trivy']['eval']['detected_unsafe_files']}/{results['scanners']['trivy']['eval']['total_unsafe_files']} unsafe files, {results['scanners']['trivy']['eval']['fp_clean_files']} FP clean files, {tv_timing['median_wall_ms']} ms")

    # Gitleaks
    gl_out = out_dir / "gitleaks.json"
    gl_timing = run_timed(
        gitleaks_dir_cmd(paths, staged, gl_out),
        runs=runs,
        warmup=1,
        allowed_rcs=(0, 1),
    )
    gl_parsed = parse_gitleaks_hits(gl_out, staged)
    results["scanners"]["gitleaks"] = {
        "timing": gl_timing,
        "total_findings_static": gl_parsed["total_findings"],
        "eval": evaluate_corpus_scanner(manifests, gl_parsed["by_file"]),
    }
    log(f"corpus gitleaks: {results['scanners']['gitleaks']['eval']['detected_unsafe_files']}/{results['scanners']['gitleaks']['eval']['total_unsafe_files']} unsafe files, {results['scanners']['gitleaks']['eval']['fp_clean_files']} FP clean files, {gl_timing['median_wall_ms']} ms")

    # TruffleHog
    th_out = out_dir / "trufflehog.jsonl"
    th_timing = run_timed_stdout_to_file(
        trufflehog_fs_cmd(paths, staged, th_out),
        th_out,
        runs=runs,
        warmup=1,
        allowed_rcs=(0, 1),
    )
    th_parsed = parse_trufflehog_hits(th_out, staged)
    results["scanners"]["trufflehog"] = {
        "timing": th_timing,
        "total_findings_static": th_parsed["total_findings"],
        "eval": evaluate_corpus_scanner(manifests, th_parsed["by_file"]),
    }
    log(f"corpus trufflehog: {results['scanners']['trufflehog']['eval']['detected_unsafe_files']}/{results['scanners']['trufflehog']['eval']['total_unsafe_files']} unsafe files, {results['scanners']['trufflehog']['eval']['fp_clean_files']} FP clean files, {th_timing['median_wall_ms']} ms")

    # OSV-Scanner
    osv_out = out_dir / "osv.json"
    osv_timing = run_timed(
        osv_cmd(paths, staged, osv_out),
        runs=runs,
        warmup=1,
        allowed_rcs=(0, 1, 128),
    )
    osv_parsed = parse_osv_hits(osv_out, staged)
    results["scanners"]["osv-scanner"] = {
        "timing": osv_timing,
        "total_findings_static": osv_parsed["total_findings"],
        "eval": evaluate_corpus_scanner(manifests, osv_parsed["by_file"]),
    }
    log(f"corpus osv-scanner: {results['scanners']['osv-scanner']['eval']['detected_unsafe_files']}/{results['scanners']['osv-scanner']['eval']['total_unsafe_files']} unsafe files, {results['scanners']['osv-scanner']['eval']['fp_clean_files']} FP clean files, {osv_timing['median_wall_ms']} ms")

    save_json(results_dir / "corpus.json", results)


def run_repo_suite(
    suite_name: str,
    repos: list[tuple[str, str, str, str]],
    work_dir: Path,
    results_dir: Path,
    uirapia_bin: Path,
    trivy_bin: Path,
    runs: int,
    sync_osv: bool = True,
    competitors: bool = True,
    advisory_cache_ttl_hours: float = 24.0,
    refresh_advisories: bool = False,
) -> None:
    paths = tool_paths(work_dir, uirapia_bin, trivy_bin)
    rules_dir = work_dir / "opengrep-rules-clean"
    if not rules_dir.is_dir():
        rules_dir = opengrep_clean_rules_dir(work_dir)
    raw_dir = work_dir / "raw" / suite_name
    adv_dir = work_dir / "advisories"
    raw_dir.mkdir(parents=True, exist_ok=True)
    adv_dir.mkdir(parents=True, exist_ok=True)

    out_json_path = results_dir / f"{suite_name}.json"
    all_res: dict[str, Any] = load_json(out_json_path, {})

    for slug, gh_repo, ref, label in repos:
        repo_dir = fetch_repo_archive(work_dir, slug, gh_repo, ref, subdir="repos")
        fc = count_files(repo_dir)
        log(f"=== {suite_name}: {slug} ({label}, {fc} files) ===")
        entry: dict[str, Any] = {
            "repo": gh_repo,
            "ref": ref,
            "label": label,
            "files_on_disk": fc,
            "scanners": {},
        }

        # Uirapia offline
        u_off = raw_dir / f"{slug}-uirapia-offline.json"
        u_off_t = run_timed(
            [str(paths["uirapia"]), "scan", str(repo_dir), "--format", "json", "--output", str(u_off)],
            runs=runs,
            warmup=1,
            allowed_rcs=(0, 1),
        )
        u_off_p = parse_uirapia_hits(u_off, repo_dir)
        entry["scanners"]["uirapia_offline"] = {
            "timing": u_off_t,
            "summary": {k: v for k, v in u_off_p.items() if k != "by_file"},
        }
        log(f"  uirapia offline: {u_off_t['median_wall_ms']} ms, {u_off_t['max_rss_mib']} MiB, {u_off_p['total_findings']} findings")

        # Attack chains via SARIF (separate quick run to extract chains cleanly)
        u_sarif = raw_dir / f"{slug}-uirapia-offline.sarif"
        run_checked(
            [str(paths["uirapia"]), "scan", str(repo_dir), "--format", "sarif", "--output", str(u_sarif)],
            allowed_rcs=(0, 1),
            label=f"uirapia sarif {slug}",
        )
        sarif_doc = load_json(u_sarif, {})
        chains = []
        for run in sarif_doc.get("runs", []) or []:
            chains.extend(run.get("properties", {}).get("attack_chains", []) or [])
        entry["attack_chains_offline"] = len(chains)

        # Uirapia advisories sync + (+OSV)
        if sync_osv:
            cache_p = adv_dir / f"{slug}.json"
            if not is_advisory_cache_fresh(
                cache_p, advisory_cache_ttl_hours, refresh_advisories
            ):
                t0 = time.perf_counter()
                sync_proc = subprocess.run(
                    [str(paths["uirapia"]), "advisories", "sync", str(repo_dir), "-o", str(cache_p)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=300,
                    check=False,
                )
                sync_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                entry["advisories_sync"] = {
                    "rc": sync_proc.returncode,
                    "wall_ms": sync_ms,
                    "stderr_tail": "\n".join(sync_proc.stderr.splitlines()[-5:]),
                    "ok": sync_proc.returncode == 0 and cache_p.is_file(),
                }
            if cache_p.is_file():
                # Read status telemetry
                st_proc = subprocess.run(
                    [str(paths["uirapia"]), "advisories", "status", str(repo_dir), "--advisory-db", str(cache_p), "--format", "json"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    check=False,
                )
                if st_proc.returncode == 0 and st_proc.stdout.strip():
                    entry["advisories_status"] = json.loads(st_proc.stdout)

                u_osv = raw_dir / f"{slug}-uirapia-osv.json"
                u_osv_t = run_timed(
                    [
                        str(paths["uirapia"]),
                        "scan",
                        str(repo_dir),
                        "--advisory-db",
                        str(cache_p),
                        "--format",
                        "json",
                        "--output",
                        str(u_osv),
                    ],
                    runs=runs,
                    warmup=1,
                    allowed_rcs=(0, 1),
                )
                u_osv_p = parse_uirapia_hits(u_osv, repo_dir)
                entry["scanners"]["uirapia_osv"] = {
                    "timing": u_osv_t,
                    "summary": {k: v for k, v in u_osv_p.items() if k != "by_file"},
                }
                log(
                    f"  uirapia +OSV: {u_osv_t['median_wall_ms']} ms, {u_osv_t['max_rss_mib']} MiB, "
                    f"SCA={u_osv_p['sca']}"
                )

        if competitors:
            # Trivy
            tv_out = raw_dir / f"{slug}-trivy.json"
            tv_t = run_timed(
                trivy_fs_cmd(paths, repo_dir, tv_out),
                runs=runs,
                warmup=1,
                allowed_rcs=(0,),
                timeout=900,
            )
            tv_p = parse_trivy_hits(tv_out, repo_dir)
            entry["scanners"]["trivy"] = {
                "timing": tv_t,
                "summary": {k: v for k, v in tv_p.items() if k != "by_file"},
            }
            log(f"  trivy: {tv_t['median_wall_ms']} ms, {tv_t['max_rss_mib']} MiB, {tv_p['total_findings']} findings")

            # Gitleaks
            gl_out = raw_dir / f"{slug}-gitleaks.json"
            gl_t = run_timed(
                gitleaks_dir_cmd(paths, repo_dir, gl_out),
                runs=runs,
                warmup=1,
                allowed_rcs=(0, 1),
                timeout=900,
            )
            gl_p = parse_gitleaks_hits(gl_out, repo_dir)
            entry["scanners"]["gitleaks"] = {
                "timing": gl_t,
                "summary": {k: v for k, v in gl_p.items() if k != "by_file"},
            }
            log(f"  gitleaks: {gl_t['median_wall_ms']} ms, {gl_t['max_rss_mib']} MiB, {gl_p['total_findings']} findings")

            # TruffleHog
            th_out = raw_dir / f"{slug}-trufflehog.jsonl"
            th_t = run_timed_stdout_to_file(
                trufflehog_fs_cmd(paths, repo_dir, th_out),
                th_out,
                runs=runs,
                warmup=1,
                allowed_rcs=(0, 1),
                timeout=900,
            )
            th_p = parse_trufflehog_hits(th_out, repo_dir)
            entry["scanners"]["trufflehog"] = {
                "timing": th_t,
                "summary": {k: v for k, v in th_p.items() if k != "by_file"},
            }
            log(f"  trufflehog: {th_t['median_wall_ms']} ms, {th_t['max_rss_mib']} MiB, {th_p['total_findings']} findings")

            # OpenGrep
            og_out = raw_dir / f"{slug}-opengrep.json"
            og_t = run_timed(
                opengrep_cmd(paths, rules_dir, repo_dir, og_out),
                runs=runs,
                warmup=1,
                allowed_rcs=(0, 1, 2),
                timeout=900,
            )
            og_p = parse_opengrep_hits(og_out, repo_dir)
            entry["scanners"]["opengrep"] = {
                "timing": og_t,
                "summary": {k: v for k, v in og_p.items() if k != "by_file"},
            }
            log(f"  opengrep: {og_t['median_wall_ms']} ms, {og_t['max_rss_mib']} MiB, {og_p['total_findings']} findings (errs={og_p['errors_count']})")

            # OSV-Scanner
            osv_out = raw_dir / f"{slug}-osv.json"
            osv_t = run_timed(
                osv_cmd(paths, repo_dir, osv_out),
                runs=runs,
                warmup=1,
                allowed_rcs=(0, 1, 128),
                timeout=900,
            )
            osv_p = parse_osv_hits(osv_out, repo_dir)
            entry["scanners"]["osv-scanner"] = {
                "timing": osv_t,
                "summary": {k: v for k, v in osv_p.items() if k != "by_file"},
            }
            log(f"  osv-scanner: {osv_t['median_wall_ms']} ms, {osv_t['max_rss_mib']} MiB, {osv_p['total_findings']} findings")

        all_res[slug] = entry
        save_json(out_json_path, all_res)


def suite_mega(
    work_dir: Path,
    results_dir: Path,
    uirapia_bin: Path,
    runs: int,
    keep_extracted: bool = False,
) -> None:
    raw_dir = work_dir / "raw" / "mega"
    raw_dir.mkdir(parents=True, exist_ok=True)
    out_path = results_dir / "mega.json"
    all_res: dict[str, Any] = load_json(out_path, {})

    for slug, gh_repo, ref, label in MEGA_REPOS:
        repo_dir = fetch_repo_archive(work_dir, slug, gh_repo, ref, subdir="mega")
        log(f"=== mega: {slug} ({gh_repo}@{label}) ===")
        out_f = raw_dir / f"{slug}.json"
        t = run_timed(
            [str(uirapia_bin), "scan", str(repo_dir), "--format", "json", "--output", str(out_f)],
            runs=runs,
            warmup=1,
            allowed_rcs=(0, 1),
            timeout=600,
        )
        parsed = parse_uirapia_hits(out_f, repo_dir)
        all_res[slug] = {
            "repo": gh_repo,
            "ref": ref,
            "label": label,
            "timing": t,
            "total_findings": parsed["total_findings"],
            "by_engine": parsed["by_engine"],
        }
        save_json(out_path, all_res)
        log(f"  {slug}: files={t['files_scanned']}, wall={t['median_wall_ms']} ms, max_rss={t['max_rss_mib']} MiB, findings={parsed['total_findings']}")
        if not keep_extracted:
            shutil.rmtree(repo_dir, ignore_errors=True)
            arc = work_dir / "downloads" / f"mega-{slug}.tar.gz"
            arc.unlink(missing_ok=True)


def make_skippable_zstd(src_zst: Path, dst_zst: Path) -> None:
    # RFC 8878 skippable frame: magic 0x184D2A50 + uint32 LE payload size + payload
    payload = b"uirapia-bench-skippable-meta-v1\x00"
    header = struct.pack("<II", 0x184D2A50, len(payload))
    with dst_zst.open("wb") as out, src_zst.open("rb") as inp:
        out.write(header)
        out.write(payload)
        shutil.copyfileobj(inp, out, length=1024 * 1024)


def suite_oci(
    work_dir: Path,
    results_dir: Path,
    uirapia_bin: Path,
    trivy_bin: Path,
    runs: int,
    advisory_cache_ttl_hours: float = 24.0,
    refresh_advisories: bool = False,
) -> None:
    oci_dir = work_dir / "oci"
    raw_dir = work_dir / "raw" / "oci"
    oci_dir.mkdir(parents=True, exist_ok=True)
    raw_dir.mkdir(parents=True, exist_ok=True)
    out_path = results_dir / "oci.json"
    all_res: dict[str, Any] = load_json(out_path, {})

    for slug, image_ref in OCI_IMAGES:
        tar_path = oci_dir / f"{slug}.tar"
        if not tar_path.is_file():
            log(f"Pulling docker image {image_ref}")
            subprocess.run(["docker", "pull", image_ref], check=True)
            log(f"Saving docker image {image_ref} -> {tar_path}")
            subprocess.run(["docker", "save", "-o", str(tar_path), image_ref], check=True)

        # Inspect layer count from manifest.json inside tar with bounded read
        layers = 0
        with tarfile.open(tar_path, "r") as tf:
            mf_bytes = read_bounded_tar_member(
                tf, "manifest.json", MAX_MANIFEST_JSON_BYTES
            )
            if mf_bytes is not None:
                mf = json.loads(mf_bytes.decode("utf-8"))
                if mf:
                    layers = len(mf[0].get("Layers", []))

        archives = [(f"{slug}.tar", tar_path, True)]
        if slug == "alpine-3.20":
            gz_path = oci_dir / f"{slug}.tar.gz"
            if not gz_path.is_file():
                with tar_path.open("rb") as inp, gzip.open(gz_path, "wb", compresslevel=6) as out:
                    shutil.copyfileobj(inp, out, length=1024 * 1024)
            zst_path = oci_dir / f"{slug}.tar.zst"
            if not zst_path.is_file():
                subprocess.run(["zstd", "-1", "-f", "-o", str(zst_path), str(tar_path)], check=True)
            skip_zst_path = oci_dir / f"{slug}.skippable.tar.zst"
            if not skip_zst_path.is_file():
                make_skippable_zstd(zst_path, skip_zst_path)
            archives.extend(
                [
                    (f"{slug}.tar.gz", gz_path, False),
                    (f"{slug}.tar.zst", zst_path, False),
                    (f"{slug}.skippable.tar.zst", skip_zst_path, False),
                ]
            )

        for label, arc_path, run_trivy_and_osv in archives:
            log(f"=== oci: {label} ({round(arc_path.stat().st_size / (1024*1024), 1)} MiB, {layers} layers) ===")
            item: dict[str, Any] = {
                "image": image_ref,
                "archive": label,
                "archive_bytes": arc_path.stat().st_size,
                "archive_mib": round(arc_path.stat().st_size / (1024 * 1024), 2),
                "layers": layers,
            }
            u_out = raw_dir / f"{label}-uirapia.json"
            u_t = run_timed(
                [str(uirapia_bin), "image", str(arc_path), "--format", "json", "--output", str(u_out)],
                runs=runs,
                warmup=1,
                allowed_rcs=(0, 1),
            )
            u_p = parse_uirapia_hits(u_out, arc_path)
            item["uirapia_offline"] = {
                "timing": u_t,
                "total_findings": u_p["total_findings"],
                "by_engine": u_p["by_engine"],
                "by_rule": u_p["by_rule"],
            }

            # SBOM package count
            sbom_out = raw_dir / f"{label}-sbom.cdx.json"
            run_checked(
                [str(uirapia_bin), "sbom", "--image", str(arc_path), "--format", "cyclonedx", "-o", str(sbom_out)],
                allowed_rcs=(0,),
                label=f"uirapia sbom {label}",
            )
            sbom_doc = load_json(sbom_out, {})
            comps = sbom_doc.get("components", []) or []
            item["packages_inventoried"] = len(comps)
            log(f"  uirapia image: {u_t['median_wall_ms']} ms, {u_t['max_rss_mib']} MiB, {len(comps)} pkgs, {u_p['total_findings']} findings")

            if run_trivy_and_osv:
                adv_cache = work_dir / "advisories" / f"oci-{slug}.json"
                if not is_advisory_cache_fresh(
                    adv_cache, advisory_cache_ttl_hours, refresh_advisories
                ):
                    run_checked(
                        [str(uirapia_bin), "advisories", "sync", "--image", str(arc_path), "-o", str(adv_cache)],
                        allowed_rcs=(0,),
                        timeout=300,
                        label=f"uirapia advisories sync --image {label}",
                    )
                if adv_cache.is_file():
                    u_osv_out = raw_dir / f"{label}-uirapia-osv.json"
                    u_osv_t = run_timed(
                        [
                            str(uirapia_bin),
                            "image",
                            str(arc_path),
                            "--advisory-db",
                            str(adv_cache),
                            "--format",
                            "json",
                            "--output",
                            str(u_osv_out),
                        ],
                        runs=runs,
                        warmup=1,
                        allowed_rcs=(0, 1),
                    )
                    u_osv_p = parse_uirapia_hits(u_osv_out, arc_path)
                    item["uirapia_osv"] = {
                        "timing": u_osv_t,
                        "total_findings": u_osv_p["total_findings"],
                        "by_engine": u_osv_p["by_engine"],
                        "sca": u_osv_p["sca"],
                    }
                    log(f"  uirapia image +OSV: {u_osv_t['median_wall_ms']} ms, {u_osv_t['max_rss_mib']} MiB, {u_osv_p['total_findings']} findings")

                tv_out = raw_dir / f"{label}-trivy.json"
                tv_t = run_timed(
                    [
                        str(trivy_bin),
                        "image",
                        "--input",
                        str(arc_path),
                        "--scanners",
                        "vuln,secret,misconfig",
                        "--skip-db-update",
                        "--skip-java-db-update",
                        "--no-progress",
                        "--quiet",
                        "--format",
                        "json",
                        "--output",
                        str(tv_out),
                    ],
                    runs=runs,
                    warmup=1,
                    allowed_rcs=(0,),
                )
                tv_p = parse_trivy_hits(tv_out, arc_path)
                item["trivy_image"] = {
                    "timing": tv_t,
                    "summary": {k: v for k, v in tv_p.items() if k != "by_file"},
                }
                log(f"  trivy image: {tv_t['median_wall_ms']} ms, {tv_t['max_rss_mib']} MiB, {tv_p['total_findings']} findings")

            all_res[label] = item
            save_json(out_path, all_res)


def generate_custom_yaml_rules(
    rules_dir: Path, count: int, mode: str = "prefilter_skipped"
) -> None:
    if mode not in ("prefilter_skipped", "ast_evaluated"):
        raise ValueError(f"Unsupported custom YAML benchmark mode: {mode!r}")
    shutil.rmtree(rules_dir, ignore_errors=True)
    rules_dir.mkdir(parents=True, exist_ok=True)
    for i in range(1, count + 1):
        target_fn = f"bench_never_exists_{i:03d}"
        if i % 2 == 0:
            lang = "python"
            prefilter = target_fn if mode == "prefilter_skipped" else "def"
            query = f'(call function: (identifier) @fn (#eq? @fn "{target_fn}"))'
        else:
            lang = "rust"
            prefilter = target_fn if mode == "prefilter_skipped" else "fn"
            query = f'(call_expression function: (identifier) @fn (#eq? @fn "{target_fn}"))'
        content = (
            "# SPDX-License-Identifier: Apache-2.0\n"
            f"id: CUSTOM-BENCH-{i:03d}\n"
            "license: Apache-2.0\n"
            "engine: sast\n"
            f"languages: [{lang}]\n"
            "severity: low\n"
            "confidence: low\n"
            "cwe: CWE-710\n"
            'owasp: "A04:2021"\n'
            f'message: "Synthetic rule {i:03d} ({mode}) for O(F + R) scaling measurement."\n'
            'remediation: "Benchmark placeholder remediation text."\n'
            f'prefilters: ["{prefilter}"]\n'
            f"query: |\n  {query}\n"
        )
        (rules_dir / f"CUSTOM-BENCH-{i:03d}.yaml").write_text(content, encoding="utf-8")


def suite_features(
    work_dir: Path,
    results_dir: Path,
    uirapia_bin: Path,
    trivy_bin: Path,
    runs: int,
) -> None:
    paths = tool_paths(work_dir, uirapia_bin, trivy_bin)
    raw_dir = work_dir / "raw" / "features"
    raw_dir.mkdir(parents=True, exist_ok=True)
    res: dict[str, Any] = {}

    # 1. Cold-start (--version, 10 runs) and incremental --diff (5 runs)
    log("=== features: cold-start & --diff ===")
    res["cold_start_version"] = run_timed([str(uirapia_bin), "--version"], runs=10, warmup=2, allowed_rcs=(0,))
    res["diff_head_1"] = run_timed(
        [str(uirapia_bin), "scan", ".", "--diff", "HEAD~1", "--format", "json"],
        runs=5,
        warmup=1,
        cwd=REPO_ROOT,
        allowed_rcs=(0, 1),
    )
    log(f"  --version median: {res['cold_start_version']['median_wall_ms']} ms | --diff HEAD~1 median: {res['diff_head_1']['median_wall_ms']} ms")

    # 2. CycloneDX 1.6 SBOM + AIBOM + OmniBOR vs Syft & Trivy
    log("=== features: SBOM / AIBOM / OmniBOR ===")
    sbom_res: dict[str, Any] = {}
    for slug in ("mcp-servers", "microservices-demo"):
        repo_dir = work_dir / "repos" / slug
        if not repo_dir.is_dir():
            continue
        item: dict[str, Any] = {}
        u_aibom = raw_dir / f"{slug}-uirapia-aibom.cdx.json"
        u_aibom_t = run_timed(
            [str(uirapia_bin), "sbom", str(repo_dir), "--format", "cyclonedx", "-o", str(u_aibom)],
            runs=runs,
            warmup=1,
            allowed_rcs=(0,),
        )
        doc_a = load_json(u_aibom, {})
        comps_a = doc_a.get("components", []) or []
        svcs_a = doc_a.get("services", []) or []
        omnibor_a = sum(
            1
            for c in comps_a
            for er in c.get("externalReferences", []) or []
            if "gitoid" in str(er.get("url", ""))
        ) + sum(
            1
            for c in comps_a
            for p in c.get("properties", []) or []
            if "omnibor" in str(p.get("name", "")).lower() or "gitoid" in str(p.get("value", "")).lower()
        )
        ml_models = sum(1 for c in comps_a if c.get("type") == "machine-learning-model")
        item["uirapia_sbom_aibom"] = {
            "timing": u_aibom_t,
            "components": len(comps_a),
            "services": len(svcs_a),
            "ml_models": ml_models,
            "omnibor_refs": omnibor_a,
        }

        u_noai = raw_dir / f"{slug}-uirapia-no-aibom.cdx.json"
        u_noai_t = run_timed(
            [str(uirapia_bin), "sbom", str(repo_dir), "--no-aibom", "--format", "cyclonedx", "-o", str(u_noai)],
            runs=runs,
            warmup=1,
            allowed_rcs=(0,),
        )
        doc_n = load_json(u_noai, {})
        item["uirapia_sbom_no_aibom"] = {
            "timing": u_noai_t,
            "components": len(doc_n.get("components", []) or []),
            "services": len(doc_n.get("services", []) or []),
        }

        syft_out = raw_dir / f"{slug}-syft.cdx.json"
        syft_t = run_timed(
            [str(paths["syft"]), "scan", f"dir:{repo_dir}", "-q", "-o", f"cyclonedx-json={syft_out}"],
            runs=runs,
            warmup=1,
            allowed_rcs=(0,),
        )
        doc_s = load_json(syft_out, {})
        item["syft"] = {
            "timing": syft_t,
            "components": len(doc_s.get("components", []) or []),
        }

        tv_sbom = raw_dir / f"{slug}-trivy.cdx.json"
        tv_sbom_t = run_timed(
            [
                str(paths["trivy"]),
                "fs",
                "--offline-scan",
                "--format",
                "cyclonedx",
                "--skip-db-update",
                "--skip-java-db-update",
                "--no-progress",
                "--quiet",
                "--output",
                str(tv_sbom),
                str(repo_dir),
            ],
            runs=runs,
            warmup=1,
            allowed_rcs=(0,),
        )
        doc_tv = load_json(tv_sbom, {})
        item["trivy_sbom"] = {
            "timing": tv_sbom_t,
            "components": len(doc_tv.get("components", []) or []),
        }
        sbom_res[slug] = item
        log(
            f"  SBOM {slug}: uirapia={u_aibom_t['median_wall_ms']}ms ({len(comps_a)} comps, {len(svcs_a)} svcs), "
            f"no-aibom={u_noai_t['median_wall_ms']}ms ({len(doc_n.get('components', []) or [])} comps), "
            f"syft={syft_t['median_wall_ms']}ms, trivy={tv_sbom_t['median_wall_ms']}ms"
        )
    res["sbom_aibom"] = sbom_res

    # 3. Streaming --git-history vs gitleaks git & trufflehog git
    log("=== features: streaming --git-history ===")
    gh_res: dict[str, Any] = {}
    git_targets = [("uirapia-repo", REPO_ROOT, 250)]
    curl_git_dir = work_dir / "repos" / "curl-git-250"
    if (curl_git_dir / ".git").exists():
        git_targets.append(("curl-git-250", curl_git_dir, 250))

    for slug, gdir, max_c in git_targets:
        commit_cnt_proc = subprocess.run(
            ["git", "-C", str(gdir), "rev-list", "--count", "HEAD"],
            stdout=subprocess.PIPE,
            text=True,
            check=True,
        )
        total_commits = int(commit_cnt_proc.stdout.strip())
        u_gh_out = raw_dir / f"{slug}-uirapia-gh.json"
        u_gh_t = run_timed(
            [
                str(uirapia_bin),
                "scan",
                str(gdir),
                "--git-history=always",
                "--max-commits",
                str(max_c),
                "--format",
                "json",
                "--output",
                str(u_gh_out),
            ],
            runs=runs,
            warmup=1,
            allowed_rcs=(0, 1),
        )
        u_gh_p = parse_uirapia_hits(u_gh_out, gdir)

        gl_gh_out = raw_dir / f"{slug}-gitleaks-git.json"
        gl_gh_t = run_timed(
            [
                str(paths["gitleaks"]),
                "git",
                str(gdir),
                "--log-opts",
                f"-n {max_c}",
                "--no-banner",
                "--no-color",
                "--exit-code",
                "0",
                "--report-format",
                "json",
                "--report-path",
                str(gl_gh_out),
            ],
            runs=runs,
            warmup=1,
            allowed_rcs=(0, 1),
        )
        gl_gh_p = parse_gitleaks_hits(gl_gh_out, gdir)

        th_gh_out = raw_dir / f"{slug}-trufflehog-git.jsonl"
        th_gh_t = run_timed_stdout_to_file(
            [
                str(paths["trufflehog"]),
                "git",
                f"file://{gdir}",
                "--max-depth",
                str(max_c),
                "--no-verification",
                "--no-update",
                "--json",
            ],
            th_gh_out,
            runs=runs,
            warmup=1,
            allowed_rcs=(0, 1),
        )
        th_gh_p = parse_trufflehog_hits(th_gh_out, gdir)

        gh_res[slug] = {
            "total_commits_in_clone": total_commits,
            "max_commits": max_c,
            "uirapia_git_history": {
                "timing": u_gh_t,
                "total_findings": u_gh_p["total_findings"],
                "secrets_findings": u_gh_p["by_engine"].get("secrets", 0),
            },
            "gitleaks_git": {
                "timing": gl_gh_t,
                "total_findings": gl_gh_p["total_findings"],
            },
            "trufflehog_git": {
                "timing": th_gh_t,
                "total_findings": th_gh_p["total_findings"],
            },
        }
        log(
            f"  git-history {slug} ({max_c}): uirapia={u_gh_t['median_wall_ms']}ms ({u_gh_t['max_rss_mib']}MiB), "
            f"gitleaks={gl_gh_t['median_wall_ms']}ms ({gl_gh_t['max_rss_mib']}MiB), "
            f"trufflehog={th_gh_t['median_wall_ms']}ms ({th_gh_t['max_rss_mib']}MiB)"
        )
    res["git_history"] = gh_res

    # 4. Custom YAML --rules O(F + R) scaling (0, 10, 50, 100) across both modes
    log("=== features: custom YAML --rules O(F + R) scaling ===")
    yaml_res: dict[str, Any] = {}
    for slug in ("uv", "django"):
        rdir = work_dir / "repos" / slug
        if not rdir.is_dir():
            continue
        by_mode: dict[str, Any] = {}
        for mode in ("prefilter_skipped", "ast_evaluated"):
            series: dict[str, Any] = {}
            for cnt in (0, 10, 50, 100):
                cmd = [
                    str(uirapia_bin),
                    "scan",
                    str(rdir),
                    "--format",
                    "json",
                    "--output",
                    str(raw_dir / f"yaml-{slug}-{mode}-{cnt}.json"),
                ]
                if cnt > 0:
                    cr_dir = work_dir / "custom-rules" / f"rules-{mode}-{cnt}"
                    generate_custom_yaml_rules(cr_dir, cnt, mode=mode)
                    cmd.extend(["--rules", str(cr_dir)])
                t = run_timed(cmd, runs=runs, warmup=1, allowed_rcs=(0, 1))
                series[str(cnt)] = t
                log(f"  --rules {slug} [{mode}] R={cnt}: {t['median_wall_ms']} ms, {t['max_rss_mib']} MiB")
            by_mode[mode] = series
        yaml_res[slug] = by_mode
    res["custom_yaml_scaling"] = yaml_res

    # 5. Attack-chain correlation overhead (--no-chains vs default)
    log("=== features: attack-chain overhead ===")
    chain_res: dict[str, Any] = {}
    for slug in ("microservices-demo", "django"):
        rdir = work_dir / "repos" / slug
        if not rdir.is_dir():
            continue
        t_on = run_timed(
            [str(uirapia_bin), "scan", str(rdir), "--format", "sarif", "--output", str(raw_dir / f"chain-{slug}-on.sarif")],
            runs=runs,
            warmup=1,
            allowed_rcs=(0, 1),
        )
        t_off = run_timed(
            [
                str(uirapia_bin),
                "scan",
                str(rdir),
                "--no-chains",
                "--format",
                "sarif",
                "--output",
                str(raw_dir / f"chain-{slug}-off.sarif"),
            ],
            runs=runs,
            warmup=1,
            allowed_rcs=(0, 1),
        )
        doc_on = load_json(raw_dir / f"chain-{slug}-on.sarif", {})
        chains_n = sum(len(r.get("properties", {}).get("attack_chains", []) or []) for r in doc_on.get("runs", []) or [])
        chain_res[slug] = {"chains_on": t_on, "chains_off": t_off, "attack_chains": chains_n}
        log(f"  chains {slug}: on={t_on['median_wall_ms']} ms ({chains_n} chains), off={t_off['median_wall_ms']} ms")
    res["attack_chain_overhead"] = chain_res

    save_json(results_dir / "features.json", res)


def main() -> int:
    parser = argparse.ArgumentParser(description="Uirapia v0.4.0 reproducible benchmark harness")
    parser.add_argument(
        "--suite",
        default="all",
        choices=("tools", "fetch", "corpus", "flagship", "modern", "mega", "oci", "features", "all"),
        help="Benchmark suite to run",
    )
    parser.add_argument("--work-dir", type=Path, default=DEFAULT_WORK_DIR)
    parser.add_argument("--results-dir", type=Path, default=None)
    parser.add_argument("--uirapia-bin", type=Path, default=DEFAULT_UIRAPIA_BIN)
    parser.add_argument("--trivy-bin", type=Path, default=DEFAULT_TRIVY_BIN)
    parser.add_argument("--runs", type=int, default=3, help="Number of timed runs per measurement")
    parser.add_argument("--keep-mega", action="store_true", help="Retain extracted mega-repo trees")
    parser.add_argument(
        "--advisory-cache-ttl-hours",
        type=float,
        default=24.0,
        help="Re-sync cached advisory DBs older than this many hours",
    )
    parser.add_argument(
        "--refresh-advisories",
        action="store_true",
        help="Force re-syncing cached advisory DBs regardless of age",
    )
    args = parser.parse_args()

    work_dir = args.work_dir.resolve()
    results_dir = (args.results_dir or (work_dir / "results")).resolve()
    work_dir.mkdir(parents=True, exist_ok=True)
    results_dir.mkdir(parents=True, exist_ok=True)

    suites = (
        ["tools", "fetch", "corpus", "flagship", "modern", "mega", "oci", "features"]
        if args.suite == "all"
        else [args.suite]
    )

    for s in suites:
        if s == "tools":
            suite_tools(work_dir, results_dir, args.uirapia_bin.resolve(), args.trivy_bin.resolve())
        elif s == "fetch":
            suite_fetch(work_dir, results_dir)
        elif s == "corpus":
            suite_corpus(work_dir, results_dir, args.uirapia_bin.resolve(), args.trivy_bin.resolve(), args.runs)
        elif s == "flagship":
            run_repo_suite(
                "flagship",
                FLAGSHIP_REPOS,
                work_dir,
                results_dir,
                args.uirapia_bin.resolve(),
                args.trivy_bin.resolve(),
                args.runs,
                sync_osv=True,
                competitors=True,
                advisory_cache_ttl_hours=args.advisory_cache_ttl_hours,
                refresh_advisories=args.refresh_advisories,
            )
            run_repo_suite(
                "extra_flagship",
                EXTRA_FLAGSHIP,
                work_dir,
                results_dir,
                args.uirapia_bin.resolve(),
                args.trivy_bin.resolve(),
                args.runs,
                sync_osv=False,
                competitors=False,
                advisory_cache_ttl_hours=args.advisory_cache_ttl_hours,
                refresh_advisories=args.refresh_advisories,
            )
        elif s == "modern":
            run_repo_suite(
                "modern",
                MODERN_REPOS,
                work_dir,
                results_dir,
                args.uirapia_bin.resolve(),
                args.trivy_bin.resolve(),
                args.runs,
                sync_osv=True,
                competitors=True,
                advisory_cache_ttl_hours=args.advisory_cache_ttl_hours,
                refresh_advisories=args.refresh_advisories,
            )
        elif s == "mega":
            suite_mega(work_dir, results_dir, args.uirapia_bin.resolve(), args.runs, keep_extracted=args.keep_mega)
        elif s == "oci":
            suite_oci(
                work_dir,
                results_dir,
                args.uirapia_bin.resolve(),
                args.trivy_bin.resolve(),
                args.runs,
                advisory_cache_ttl_hours=args.advisory_cache_ttl_hours,
                refresh_advisories=args.refresh_advisories,
            )
        elif s == "features":
            suite_features(work_dir, results_dir, args.uirapia_bin.resolve(), args.trivy_bin.resolve(), args.runs)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
