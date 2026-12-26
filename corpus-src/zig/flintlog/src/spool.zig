//! Sealed spool for records waiting for an upload window.
//!
//! The spool can sit on a card for a whole winter, so it uses the long-nonce
//! construction and never has to count records across reboots.

const std = @import("std");

const Box = std.crypto.aead.chacha_poly.XChaCha20Poly1305; //@PS +zig-l2-xchacha

pub const overhead = Box.nonce_length + Box.tag_length;

/// Seal a record into the spool, laid out as nonce, tag, ciphertext.
pub fn put(io: std.Io, key: [Box.key_length]u8, record: []const u8, out: []u8) !void {
    const nonce = out[0..Box.nonce_length];
    try io.randomSecure(nonce);
    const tag = out[Box.nonce_length..overhead];
    Box.encrypt(out[overhead..], tag, record, "", nonce.*, key); //@PS zig-l2-xchacha|XChaCha20-Poly1305|2|algorithm|aliased import: std.crypto.aead.chacha_poly.XChaCha20Poly1305 bound to Box
}
