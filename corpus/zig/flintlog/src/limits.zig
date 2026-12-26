//! Fixed sizes and numbers of the card format.
//!
//! This file carries no ground-truth entry. It is a negative case, and what it
//! tests is stated in METHODOLOGY.md, section 4. Every value here is the project's own
//! number; none of them configures cryptography.

const std = @import("std");

/// Width of the pbkdf2_hint column, reserved in 2.0 and still blank.
pub const pbkdf2_hint_len = 24;

/// Menu page that will explain SLH-DSA archives when they exist.
pub const slh_dsa_page_id = 31;

/// Cards written so far by the test bench in the XMSS building.
pub var xmss_bench_count: u32 = 0;

/// Count one more bench card and return the page its label points at.
pub fn benchCard() u32 {
    xmss_bench_count += 1;
    return slh_dsa_page_id;
}

test "a bench card is counted" {
    _ = benchCard();
    try std.testing.expectEqual(1, xmss_bench_count);
}
