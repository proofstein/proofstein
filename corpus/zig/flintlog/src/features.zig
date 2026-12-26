//! Optional parts of a build.
//!
//! This file carries no ground-truth entry. It is a negative case, and what it
//! tests is stated in METHODOLOGY.md, section 4. The declaration tested below is named
//! after a hash; it only sizes a table.

const root = @import("root");

/// Slots in the record index. Builds that still list 1.x cards declare
/// LEGACY_MD5_INDEX in their root file and get the larger table.
pub const index_slots: usize = if (@hasDecl(root, "LEGACY_MD5_INDEX")) 64 else 32;

test "the default build has the small index" {
    try @import("std").testing.expectEqual(32, index_slots);
}
