// Package sealing builds the AEADs a visitor pass can be sealed with.
//
// Nothing outside this package names a cipher. internal/passes picks a
// constructor by store name and never sees which one it got.
package sealing

import (
	"crypto/cipher"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

// NewPassAEAD builds the AEAD for visitor passes. The extended nonce lets every
// gate pick nonces at random without coordinating.
func NewPassAEAD(key []byte) (cipher.AEAD, error) {
	aead, err := chacha20poly1305.NewX(key) //@PS go2-l1-xchacha|XChaCha20-Poly1305|1|algorithm|visitor pass AEAD
	if err != nil {
		return nil, fmt.Errorf("sealing: pass key: %w", err)
	}
	return aead, nil
}
