# SPDX-License-Identifier: Apache-2.0
import subprocess


def run_ping_safe(user_host: str) -> bytes:
    # SAFE: explicit argument vector without shell invocation
    return subprocess.check_output(["ping", "-c", "1", "--", user_host])
