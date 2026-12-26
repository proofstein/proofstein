//! Service codes and pairing keys for the people who visit a station.

const std = @import("std");

/// The six digit code that opens the station's service menu for one visit.
pub fn serviceCode(visit: u64) u32 {
    var generator = std.Random.Xoshiro256.init(visit); //@PS zig-l1-xoshiro|Xoshiro256 PRNG|1|algorithm|service code drawn from std.Random.Xoshiro256, a predictable generator seeded with the visit number
    return generator.random().uintLessThan(u32, 1_000_000);
}

/// The key a technician's tablet pairs with.
pub fn pairingKey(io: std.Io) ![32]u8 {
    var key: [32]u8 = undefined;
    try io.randomSecure(&key);
    return key;
}
