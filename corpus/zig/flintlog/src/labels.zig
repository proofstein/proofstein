//! Switches and labels of the service menu.
//!
//! This file carries no ground-truth entry. It is a negative case, and what it
//! tests is stated in METHODOLOGY.md, section 4. The strings are shown on a screen;
//! turning a switch on changes no cryptography.

const std = @import("std");

pub const Switch = struct { name: []const u8, label: []const u8, on: bool };

pub const switches = [_]Switch{
    .{ .name = "hide-rc4-notice", .label = "Hide the RC4 notice from 2015", .on = true },
    .{ .name = "falcon-512-poster", .label = "Show the Falcon-512 poster on the idle screen", .on = false },
    .{ .name = "night-mode", .label = "Night mode", .on = true },
};

/// Whether a named switch is on.
pub fn isOn(name: []const u8) bool {
    for (switches) |entry| {
        if (std.mem.eql(u8, entry.name, name)) return entry.on;
    }
    return false;
}

test "unknown switches are off" {
    try std.testing.expect(!isOn("no-such-switch"));
}
