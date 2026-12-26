//! Record names and segment tags.
//!
//! The hash is bound to a local name because the first stations shipped with
//! another one, and the call sites were left alone when it changed.

const std = @import("std");

const RecordHash = std.crypto.hash.sha2.Sha256;

/// The name a record is filed under.
pub fn recordName(record: []const u8) [RecordHash.digest_length]u8 {
    var name: [RecordHash.digest_length]u8 = undefined;
    RecordHash.hash(record, &name, .{});
    return name;
}

/// Tag a segment for the relay, which holds the key but verifies no signatures.
pub fn segmentTag(key: []const u8, segment: []const u8) [32]u8 {
    var tag: [32]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha256.create(&tag, segment, key);
    return tag;
}
