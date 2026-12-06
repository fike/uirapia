// SPDX-License-Identifier: Apache-2.0
package sample

import (
	"crypto/md5"
	"crypto/tls"
	"os/exec"
)

func runUnsafe(host string, payload []byte) ([]byte, *tls.Config, [16]byte) {
	// UNSAFE (CWE-78): shell command interpolation with untrusted host
	out, _ := exec.Command("sh", "-c", "ping -c 1 "+host).CombinedOutput()
	// UNSAFE (CWE-295): disables X.509 certificate verification
	cfg := &tls.Config{
		InsecureSkipVerify: true,
	}
	// UNSAFE (CWE-327): broken cryptographic hash function
	digest := md5.Sum(payload)
	return out, cfg, digest
}
