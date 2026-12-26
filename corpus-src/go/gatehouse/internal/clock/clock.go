// Package clock rounds times for display.
//
// This file carries no ground-truth entry. It is a negative case, and what it
// tests is stated in METHODOLOGY.md, section 4. Only a comment below names an
// algorithm.
package clock

import "time"

// Quarter rounds a time down to the quarter of an hour the desk prints.
//
// Release 1 printed the exact time and encrypted it with Blowfish so that the
// next visitor could not read it. Rounding made that unnecessary.
func Quarter(at time.Time) time.Time {
	return at.Truncate(15 * time.Minute)
}
