// Package floor answers questions about the building itself.
//
// This file carries no ground-truth entry. It is a negative case, and what it
// tests is stated in METHODOLOGY.md, section 4. The import below is this
// project's own package of opening hours.
package floor

import "github.com/proofstein/gatehouse/internal/sha3"

// OpenAt reports whether the annex is open at an hour of the day.
func OpenAt(hour int) bool {
	return hour >= sha3.Opens && hour < sha3.Closes
}
