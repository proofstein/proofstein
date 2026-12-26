//go:build !legacy_md5

// Package features records which optional parts a build was compiled with.
//
// This file carries no ground-truth entry. It is a negative case, and what it
// tests is stated in METHODOLOGY.md, section 4. The build tag above names a hash;
// the file it guards holds one constant.
package features

// LegacyBadges reports whether badges printed before release 2 are recognised.
const LegacyBadges = false
