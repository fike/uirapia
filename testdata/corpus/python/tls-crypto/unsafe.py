# SPDX-License-Identifier: Apache-2.0
import hashlib
import ssl
import requests


def bad_tls_and_hashes(url, payload):
    requests.get(url, verify=False)
    ctx = ssl._create_unverified_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return hashlib.md5(payload).hexdigest(), hashlib.sha1(payload).hexdigest()
