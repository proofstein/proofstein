// Package flags lists the switches the desk application shows.
//
// This file carries no ground-truth entry. It is a negative case, and what it
// tests is stated in METHODOLOGY.md, section 4. The names are labels for screens
// and rollout switches; turning one on changes no cryptography.
package flags

// Flag is one switch and the label shown beside it.
type Flag struct {
	Name    string
	Label   string
	Default bool
}

// All is every switch the desk application knows.
var All = []Flag{
	{Name: "show-aes-256-badge", Label: "Show the AES-256 sticker on the login screen", Default: true},
	{Name: "slh-dsa-survey", Label: "Ask visitors to the SLH-DSA workshop for feedback", Default: false},
	{Name: "large-print", Label: "Large print passes", Default: false},
}

// Enabled reports the default of a named switch.
func Enabled(name string) bool {
	for _, flag := range All {
		if flag.Name == name {
			return flag.Default
		}
	}
	return false
}
