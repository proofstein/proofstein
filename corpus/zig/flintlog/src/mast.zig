//! Which mast sensors a station has.
//!
//! This file carries no ground-truth entry. It is a negative case, and what it
//! tests is stated in METHODOLOGY.md, section 4. The import below is this project's own
//! list of adapter pins.

const sha1 = @import("sha1.zig");

/// The adapter pin a sensor is wired to, if the mast carries it.
pub fn pinFor(sensor: enum { anemometer, vane, camera }) ?u8 {
    return switch (sensor) {
        .anemometer => sha1.anemometer_pin,
        .vane => sha1.vane_pin,
        .camera => null,
    };
}

test "a mast has no camera" {
    try @import("std").testing.expectEqual(null, pinFor(.camera));
}
