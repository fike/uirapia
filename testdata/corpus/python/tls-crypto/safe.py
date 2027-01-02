# SPDX-License-Identifier: Apache-2.0
import hashlib
import ssl
import requests


def safe_tls_and_hashes(url, payload):
    requests.get(url, verify=True)
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    checksum = hashlib.md5(payload, usedforsecurity=False).hexdigest()
    return checksum, hashlib.sha256(payload).hexdigest()
