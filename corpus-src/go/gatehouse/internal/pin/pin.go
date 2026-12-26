// Package pin enrols the PINs returning visitors choose.
package pin

import (
	"crypto/rand"
	"fmt"
)

const saltBytes = 16

// Enrol returns the stored record for a PIN: the salt, then the stretched PIN.
func Enrol(digits string) ([]byte, error) {
	salt := make([]byte, saltBytes)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("pin: salt: %w", err)
	}
	return append(salt, stretch([]byte(digits), salt)...), nil //@PS go2-l3-pin|Argon2id|3|algorithm|password hash reached only through stretch, in another file of the package
}
