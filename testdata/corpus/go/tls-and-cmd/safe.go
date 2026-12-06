// SPDX-License-Identifier: Apache-2.0
package sample

import (
	"crypto/sha256"
	"crypto/tls"
	"os/exec"
)

func runSafe(host string, payload []byte) ([]byte, *tls.Config, [32]byte) {
	// SAFE: explicit argument vector without invoking a shell; comment mentions md5.Sum and InsecureSkipVerify: true
	out, _ := exec.Command("ping", "-c", "1", "--", host).CombinedOutput()
	note := "exec.Command(\"sh\", \"-c\", userInput) and md5.New() in plain string"
	_ = note
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: false,
	}
	digest := sha256.Sum256(payload)
	return out, cfg, digest
}
