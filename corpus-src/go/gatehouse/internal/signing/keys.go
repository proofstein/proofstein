// Package signing holds the gatehouse's long-lived keys.
//
// The day sheet is signed with Ed25519. The P-384 key identifies the gatehouse
// to the site controller, and the RSA key is there for the parking system,
// which verifies nothing newer.
package signing

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
)

// KeyRing is the full set of keys a gatehouse needs at startup.
type KeyRing struct {
	Sheet   ed25519.PrivateKey
	Site    *ecdsa.PrivateKey
	Parking *rsa.PrivateKey
}

// Generate creates a fresh key ring. Production sites load theirs from disk.
func Generate() (*KeyRing, error) {
	_, sheet, err := ed25519.GenerateKey(rand.Reader) //@PS go2-l1-ed25519|Ed25519|1|algorithm|day sheet signing key
	if err != nil {
		return nil, fmt.Errorf("signing: sheet key: %w", err)
	}

	site, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader) //@PS go2-l1-ecdsa|ECDSA-P384|1|algorithm|site controller identity key
	if err != nil {
		return nil, fmt.Errorf("signing: site key: %w", err)
	}

	parking, err := rsa.GenerateKey(rand.Reader, 3072) //@PS go2-l1-rsa|RSA-3072|1|algorithm|parking system key
	if err != nil {
		return nil, fmt.Errorf("signing: parking key: %w", err)
	}

	return &KeyRing{Sheet: sheet, Site: site, Parking: parking}, nil
}
