package signing

import "crypto/ed25519"

// Endorse signs a document on behalf of the gatehouse.
func Endorse(keys *KeyRing, document []byte) []byte {
	return ed25519.Sign(keys.Sheet, document)
}
