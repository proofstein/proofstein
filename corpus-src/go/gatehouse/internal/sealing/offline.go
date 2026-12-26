package sealing

import (
	"crypto/rand"
	"fmt"

	box "golang.org/x/crypto/nacl/secretbox" //@PS +go2-l2-secretbox
)

// SealOffline seals the pass bundle a gate keeps for when the network is down.
// The gate firmware opens it with its NaCl library, hence the format.
func SealOffline(bundle []byte, key *[32]byte) ([]byte, error) {
	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, fmt.Errorf("sealing: nonce: %w", err)
	}
	return box.Seal(nonce[:], bundle, &nonce, key), nil //@PS go2-l2-secretbox|XSalsa20-Poly1305|2|algorithm|aliased import: x/crypto/nacl/secretbox imported as "box"
}
