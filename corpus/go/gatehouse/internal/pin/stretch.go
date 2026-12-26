package pin

import "golang.org/x/crypto/argon2"

// stretch turns a short PIN into something worth storing. The cost is set for
// the desk terminals, which have 256 MiB to spare.
func stretch(digits, salt []byte) []byte {
	return argon2.IDKey(digits, salt, 3, 64*1024, 2, 32)
}
