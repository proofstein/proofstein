//! Station signing keys.
//!
//! A closed segment is signed with Ed25519 for today's readers and with ML-DSA
//! for the archive. The P-256 key identifies the station to the upload gateway.

const std = @import("std");

const sign = std.crypto.sign;

pub const Signatures = struct {
    segment: [sign.Ed25519.Signature.encoded_length]u8,
    archive: [sign.mldsa.MLDSA65.Signature.encoded_length]u8,
};

pub const Station = struct {
    segment: sign.Ed25519.KeyPair,
    archive: sign.mldsa.MLDSA65.KeyPair,
    gateway: sign.ecdsa.EcdsaP256Sha256.KeyPair,

    /// Build a fresh set of keys. Deployed stations load theirs from the card.
    pub fn generate(io: std.Io) Station {
        return .{
            .segment = sign.Ed25519.KeyPair.generate(io), //@PS zig-l1-ed25519|Ed25519|1|algorithm|segment signing key
            .archive = sign.mldsa.MLDSA65.KeyPair.generate(io), //@PS zig-l1-mldsa|ML-DSA-65|1|algorithm|archive signing key
            .gateway = sign.ecdsa.EcdsaP256Sha256.KeyPair.generate(io), //@PS zig-l1-ecdsa|ECDSA-P256|1|algorithm|upload gateway identity key
        };
    }

    /// Sign a closed segment for both readers.
    pub fn signSegment(station: *const Station, segment: []const u8) !Signatures {
        const today = try station.segment.sign(segment, null);
        const later = try station.archive.sign(segment, null);
        return .{ .segment = today.toBytes(), .archive = later.toBytes() };
    }
};
