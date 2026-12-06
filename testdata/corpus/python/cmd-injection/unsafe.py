# SPDX-License-Identifier: Apache-2.0
import subprocess


def run_ping_unsafe(user_host: str) -> bytes:
    # UNSAFE (CWE-78): shell interpolation of untrusted input
    return subprocess.check_output(f"ping -c 1 {user_host}", shell=True)
