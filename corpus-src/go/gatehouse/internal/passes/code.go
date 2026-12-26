package passes

import (
	crand "crypto/rand"
	"fmt"
	"math/rand"
)

// VisitorCode returns the six digit code printed on a visitor pass, which opens
// the turnstile when the scanner is out of order.
func VisitorCode() int {
	return rand.Intn(1000000) //@PS go2-l1-mathrand|math/rand PRNG|1|algorithm|turnstile code drawn from math/rand, a predictable generator
}

// NewKioskSecret returns the secret a self-service kiosk authenticates with.
func NewKioskSecret() ([]byte, error) {
	secret := make([]byte, 32)
	if _, err := crand.Read(secret); err != nil {
		return nil, fmt.Errorf("passes: kiosk secret: %w", err)
	}
	return secret, nil
}
