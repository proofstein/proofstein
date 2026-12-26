//! Config reader.
//!
//! The file is a flat `key = value` list; anything after a '#' is a comment.

const std = @import("std");

pub const Settings = struct {
    writer: []const u8 = "sealed-segment",
    record_cipher: []const u8 = "",
    segment_signature: []const u8 = "",
    archive_signature: []const u8 = "",
    archive_key_agreement: []const u8 = "",
    record_hash: []const u8 = "",
};

/// Read a station config. The settings point into `storage`.
pub fn load(io: std.Io, path: []const u8, storage: []u8) !Settings {
    return parse(try std.Io.Dir.cwd().readFile(io, path, storage));
}

fn parse(text: []const u8) Settings {
    var settings: Settings = .{};
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw| {
        var halves = std.mem.splitScalar(u8, raw, '#');
        const line = halves.first();
        const at = std.mem.findScalar(u8, line, '=') orelse continue;
        const key = std.mem.trim(u8, line[0..at], " \t");
        const value = std.mem.trim(u8, line[at + 1 ..], " \t\r");
        inline for (comptime std.meta.fieldNames(Settings)) |name| {
            if (std.mem.eql(u8, key, name)) @field(settings, name) = value;
        }
    }
    return settings;
}

test "comments and unknown keys are ignored" {
    const settings = parse("# header\nwriter = plain # why\nother = 1\n");
    try std.testing.expectEqualStrings("plain", settings.writer);
}
