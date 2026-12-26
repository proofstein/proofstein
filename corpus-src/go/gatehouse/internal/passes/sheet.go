package passes

import "github.com/proofstein/gatehouse/internal/signing"

// SignSheet signs the day sheet the gates download each morning.
func SignSheet(keys *signing.KeyRing, sheet []byte) []byte {
	return signing.Endorse(keys, sheet) //@PS go2-l3-sheet|Ed25519|3|algorithm|signature reached only through signing.Endorse, in another package
}
