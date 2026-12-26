//! The text flintlog prints when it is started without a config.
//!
//! This file carries no ground-truth entry. It is a negative case, and what it
//! tests is stated in METHODOLOGY.md, section 4. Nothing here runs an algorithm.

pub const usage =
    \\usage: flintlog <config>
    \\
    \\Writes, seals and signs one record as the config describes.
    \\
    \\RSA station keys from flintlog 1.x are not read. Run the station setup
    \\again to replace an RSA key before upgrading.
    \\
;
