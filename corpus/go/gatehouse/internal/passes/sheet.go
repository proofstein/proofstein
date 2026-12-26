package passes

import "github.com/proofstein/gatehouse/internal/signing"

// SignSheet signs the day sheet the gates download each morning.
func SignSheet(keys *signing.KeyRing, sheet []byte) []byte {
	return signing.Endorse(keys, sheet)
}
