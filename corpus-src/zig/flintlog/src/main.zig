//! flintlog -- write, seal and sign one weather record.

const std = @import("std");

const access = @import("access.zig");
const config = @import("config.zig");
const digest = @import("digest.zig");
const help = @import("help.zig");
const identity = @import("identity.zig");
const spool = @import("spool.zig");
const uplink = @import("uplink.zig");
const writer = @import("writer.zig");

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 2) {
        std.debug.print("{s}", .{help.usage});
        return error.Usage;
    }

    var storage: [4096]u8 = undefined;
    const settings = try config.load(io, args[1], &storage);

    const station = identity.Station.generate(io);
    const session = uplink.Session.generate(io);

    var key: [32]u8 = undefined;
    try io.randomSecure(&key);

    const record = "station=ridge-04 wind=14.2 gust=21.7 pressure=1009.3";
    const name = digest.recordName(record);

    var sealed: writer.Sealed = undefined;
    try writer.append(io, settings.writer, key, record, &name, &sealed);

    const signatures = try station.signSegment(sealed.slice());
    const tag = digest.segmentTag(&key, sealed.slice());

    var spooled: [record.len + spool.overhead]u8 = undefined;
    try spool.put(io, key, record, &spooled);

    const pairing = try access.pairingKey(io);

    std.debug.print(
        "flintlog ready: writer={s} cipher={s} name={x} sealed={d}B sig={d}B archive_sig={d}B tag={d}B spool={d}B uplink={d}B code={d:0>6} pairing={d}B\n",
        .{
            settings.writer,         settings.record_cipher, name[0..6],
            sealed.slice().len,      signatures.segment.len, signatures.archive.len,
            tag.len,                 spooled.len,            session.offer().len,
            access.serviceCode(417), pairing.len,
        },
    );
}

test {
    std.testing.refAllDecls(@This());
    _ = @import("features.zig");
    _ = @import("labels.zig");
    _ = @import("limits.zig");
    _ = @import("lms.zig");
    _ = @import("mast.zig");
    _ = @import("rounding.zig");
}
