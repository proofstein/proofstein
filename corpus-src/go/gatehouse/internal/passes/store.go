// Package passes keeps the visitor passes a gatehouse has issued.
//
// Stores are resolved by the name in the config file, so adding one does not
// mean touching cmd/.
package passes

import (
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/proofstein/gatehouse/internal/sealing"
)

// ErrUnknownStore is returned when the config names a store nobody registered.
var ErrUnknownStore = errors.New("passes: unknown store")

type passFactory func(key []byte) (cipher.AEAD, error)

// stores maps a store name to the constructor of the AEAD it seals with.
var stores = map[string]passFactory{
	"sealed-memory": sealing.NewPassAEAD, //@PS +go2-l3-store
	"sealed-spool":  sealing.NewPassAEAD,
}

// Store holds sealed passes by reference.
type Store struct {
	aead  cipher.AEAD
	items map[string][]byte
}

// Open resolves a store by config name.
func Open(name string, key []byte) (*Store, error) {
	factory, ok := stores[name]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnknownStore, name)
	}
	aead, err := factory(key) //@PS go2-l3-store|XChaCha20-Poly1305|3|algorithm|AEAD reached only through the store table; its constructor is in internal/sealing
	if err != nil {
		return nil, err
	}
	return &Store{aead: aead, items: map[string][]byte{}}, nil
}

// Put seals a pass and files it under its reference.
func (s *Store) Put(reference string, pass []byte) ([]byte, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("passes: nonce: %w", err)
	}
	sealed := s.aead.Seal(nonce, nonce, pass, []byte(reference))
	s.items[reference] = sealed
	return sealed, nil
}
