// Package audit names and tags the entries of the audit trail.
//
// The hash import is aliased because the trail has outlived two of them, and
// the call sites were left alone both times.
package audit

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"

	trail "crypto/sha512" //@PS +go2-l2-sha512
)

// Reference returns the name an entry is filed under.
func Reference(entry []byte) string {
	sum := trail.Sum512(entry) //@PS go2-l2-sha512|SHA-512|2|algorithm|aliased import: crypto/sha512 imported as "trail"
	return hex.EncodeToString(sum[:])
}

// Tag authenticates an entry to the auditor who shares the key.
func Tag(key, entry []byte) []byte {
	mac := hmac.New(sha256.New, key) //@PS go2-l1-hmac|HMAC-SHA-256|1|algorithm|audit trail entry tag
	mac.Write(entry)
	return mac.Sum(nil)
}
