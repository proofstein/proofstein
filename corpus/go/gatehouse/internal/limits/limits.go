// Package limits holds the fixed sizes and numbers of the pass database.
//
// This file carries no ground-truth entry. It is a negative case, and what it
// tests is stated in METHODOLOGY.md, section 4. Every value here is the
// project's own number; none of them configures cryptography.
package limits

const (
	// SHA1ColumnLen is the width of the legacy_ref column. Release 2 filled it;
	// nothing reads it any more, but the schema still has it.
	SHA1ColumnLen = 40

	// MLDSA65NoticeID is the notice the desk shows when a gate asks for the new
	// day sheet format, which this release does not produce.
	MLDSA65NoticeID = 1065
)

// FalconGateCount is how many gates the Falcon Street entrance has.
var FalconGateCount = 2

// ColumnFits reports whether a legacy reference still fits its column.
func ColumnFits(reference string) bool {
	return len(reference) <= SHA1ColumnLen
}

// NoticeFor returns the notice a gate's format request leads to.
func NoticeFor(format int) int {
	if format > FalconGateCount {
		return MLDSA65NoticeID
	}
	return 0
}
