//! Key agreement with the archive.
//!
//! Uploads carry thirty years' worth of confidentiality for the stations on
//! private land, so the session needs both halves, ML-KEM and X25519, to fail.

const std = @import("std");

const MLKem768 = std.crypto.kem.ml_kem.MLKem768;
const X25519 = std.crypto.dh.X25519;

pub const offer_bytes = MLKem768.PublicKey.encoded_length + X25519.public_length;

pub const Session = struct {
    kem: MLKem768.KeyPair,
    curve: X25519.KeyPair,

    pub fn generate(io: std.Io) Session {
        return .{
            .kem = MLKem768.KeyPair.generate(io), //@PS zig-l1-mlkem|ML-KEM-768|1|algorithm|post-quantum half of the archive session
            .curve = X25519.KeyPair.generate(io), //@PS zig-l1-x25519|ECDH-X25519|1|algorithm|classical half of the archive session
        };
    }

    /// What the station sends the archive: both public halves.
    pub fn offer(session: *const Session) [offer_bytes]u8 {
        return session.kem.public_key.toBytes() ++ session.curve.public_key;
    }
};
