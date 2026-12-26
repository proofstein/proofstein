// Package uplink agrees the key for the site controller link.
//
// The controller holds visitor lists that stay sensitive for years, so the link
// runs ML-KEM and X25519 side by side and needs both to fail.
package uplink

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"fmt"
)

// Link holds the private halves for one connection.
type Link struct {
	kem   *mlkem.DecapsulationKey1024
	curve *ecdh.PrivateKey
}

// New generates both private halves.
func New() (*Link, error) {
	kem, err := mlkem.GenerateKey1024() //@PS go2-l1-mlkem|ML-KEM-1024|1|algorithm|post-quantum half of the site controller link
	if err != nil {
		return nil, fmt.Errorf("uplink: kem key: %w", err)
	}
	curve, err := ecdh.X25519().GenerateKey(rand.Reader) //@PS go2-l1-x25519|ECDH-X25519|1|algorithm|classical half of the site controller link
	if err != nil {
		return nil, fmt.Errorf("uplink: curve key: %w", err)
	}
	return &Link{kem: kem, curve: curve}, nil
}

// Offer is what the gatehouse sends the controller: both public halves.
func (l *Link) Offer() []byte {
	return append(l.kem.EncapsulationKey().Bytes(), l.curve.PublicKey().Bytes()...)
}
