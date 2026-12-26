//! Record sealing.
//!
//! Records leave the station sealed under a per-segment key, so a card pulled
//! out of an unattended station reads as noise.

const std = @import("std");

const Aes256Gcm = std.crypto.aead.aes_gcm.Aes256Gcm;

pub const nonce_bytes = Aes256Gcm.nonce_length;
pub const tag_bytes = Aes256Gcm.tag_length;
pub const overhead = nonce_bytes + tag_bytes;

/// Seal one record into `out`, laid out as nonce, tag, ciphertext.
pub fn sealRecord(io: std.Io, key: [32]u8, record: []const u8, name: []const u8, out: []u8) !void {
    const nonce = out[0..nonce_bytes];
    try io.randomSecure(nonce);
    const tag = out[nonce_bytes..overhead];
    Aes256Gcm.encrypt(out[overhead..], tag, record, name, nonce.*, key); //@PS zig-l1-aesgcm|AES-256-GCM|1|algorithm|log record AEAD
}
