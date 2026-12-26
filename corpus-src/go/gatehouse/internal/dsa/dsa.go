// Package dsa drives the digital signage adapter in the lobby.
//
// This file carries no ground-truth entry. It is a negative case, and what it
// tests is stated in METHODOLOGY.md, section 4. DSA is the vendor's name for the
// adapter; nothing here signs anything.
package dsa

import "fmt"

// DSA is one signage adapter on the building network.
type DSA struct {
	Address string
	Rows    int
}

// NewDSA returns the adapter at an address.
func NewDSA(address string) *DSA {
	return &DSA{Address: address, Rows: 4}
}

// Welcome formats the line shown when a visitor arrives.
func (d *DSA) Welcome(visitor string, floor int) string {
	return fmt.Sprintf("Welcome %s, please take the lift to floor %d", visitor, floor)
}
