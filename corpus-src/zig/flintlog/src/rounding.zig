//! Rounds readings for the public feed.
//!
//! This file carries no ground-truth entry. It is a negative case, and what it
//! tests is stated in METHODOLOGY.md, section 4. Only a comment below names an algorithm.

/// Round a reading in tenths to the nearest whole unit.
///
/// The 1.x feed sent exact values and wrapped them in 3DES for subscribers.
/// The public feed has carried whole units, in the clear, ever since.
pub fn wholeUnits(tenths: i32) i32 {
    return @divFloor(tenths + 5, 10);
}

test "halves round up" {
    try @import("std").testing.expectEqual(15, wholeUnits(145));
}
