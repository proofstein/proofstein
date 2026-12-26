//! Log writers.
//!
//! Writers are resolved by the name in config/flintlog.conf and reached through
//! a function pointer, so adding one does not mean touching main.

const std = @import("std");

const seal = @import("seal.zig");

pub const max_record = 512;

/// One sealed record, in a buffer of its own.
pub const Sealed = struct {
    bytes: [max_record + seal.overhead]u8,
    len: usize,

    pub fn slice(sealed: *const Sealed) []const u8 {
        return sealed.bytes[0..sealed.len];
    }
};

const SealFn = *const fn (io: std.Io, key: [32]u8, record: []const u8, name: []const u8, out: []u8) anyerror!void;

const Writer = struct { name: []const u8, sealFn: SealFn };

const writers = [_]Writer{
    .{ .name = "sealed-segment", .sealFn = seal.sealRecord }, //@PS +zig-l3-wrapper
    .{ .name = "sealed-ring", .sealFn = seal.sealRecord },
};

/// Seal a record with the writer the config names.
pub fn append(io: std.Io, name: []const u8, key: [32]u8, record: []const u8, reference: []const u8, out: *Sealed) !void {
    if (record.len > max_record) return error.RecordTooLong;
    const chosen = for (writers) |candidate| {
        if (std.mem.eql(u8, candidate.name, name)) break candidate;
    } else return error.UnknownWriter;

    out.len = record.len + seal.overhead;
    try chosen.sealFn(io, key, record, reference, out.bytes[0..out.len]); //@PS zig-l3-wrapper|AES-256-GCM|3|algorithm|AEAD reached only through the writer table; the helper is in seal.zig
}
