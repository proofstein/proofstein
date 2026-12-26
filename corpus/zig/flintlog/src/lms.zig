//! Reads the lightning monitoring sensor on the mast.
//!
//! This file carries no ground-truth entry. It is a negative case, and what it
//! tests is stated in METHODOLOGY.md, section 4. LMS is the sensor's product name; nothing
//! here signs or verifies.

const std = @import("std");

/// One line of LMS output: strikes seen and the distance of the nearest.
pub const LmsReading = struct { strikes: u16, nearest_km: u16 };

/// Parse the "strikes,distance" line an LMS unit sends every minute.
pub fn parseLms(line: []const u8) !LmsReading {
    var fields = std.mem.splitScalar(u8, std.mem.trim(u8, line, " \r\n"), ',');
    const strikes = try std.fmt.parseInt(u16, fields.first(), 10);
    const nearest = try std.fmt.parseInt(u16, fields.next() orelse return error.ShortLine, 10);
    return .{ .strikes = strikes, .nearest_km = nearest };
}

test "a reading is two numbers" {
    const reading = try parseLms("3,12\r\n");
    try std.testing.expectEqual(12, reading.nearest_km);
}
