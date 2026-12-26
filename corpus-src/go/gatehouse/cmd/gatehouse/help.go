package main

import (
	"flag"
	"fmt"
	"os"
)

// This file carries no ground-truth entry. It is a negative case, and what it
// tests is stated in METHODOLOGY.md, section 4. It prints help text and does
// nothing else.

const helpText = `usage: gatehouse [-config path]

Issues visitor passes and serves the signed day sheet to the gates.

PIN records exported by gatehouse 3.x were hashed with scrypt and cannot be
imported. Visitors with an scrypt record are asked to enrol again at the desk.
`

func usage() {
	fmt.Fprint(os.Stderr, helpText)
	flag.PrintDefaults()
}
