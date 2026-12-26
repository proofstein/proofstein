# flintlog

Append-only log for unattended weather stations. Seals each record as it is
written, signs every closed segment, and agrees a key with the archive when a
station uploads.

## Building

```
zig build
zig build run -- config/flintlog.conf
```

Requires Zig 0.17. `zig build` also runs the tests.

## Layout

| Path               | What lives there                                 |
| ------------------ | ------------------------------------------------ |
| `src/main.zig`     | entry point                                      |
| `src/seal.zig`     | record AEAD                                      |
| `src/writer.zig`   | log writers, resolved by config name             |
| `src/identity.zig` | the station's signing keys                       |
| `src/uplink.zig`   | key agreement with the archive                   |
| `src/digest.zig`   | record names and tags                            |
| `src/spool.zig`    | sealed spool for records waiting for an upload   |
| `src/access.zig`   | service codes and pairing keys                   |
| `src/config.zig`   | the flat `key = value` config reader             |

## Archive signatures

The archive keeps segments for thirty years, so a segment is signed twice: with
Ed25519 for today's readers and with ML-DSA for the later ones.

## Test material

`keys/` holds throwaway keys and a self-signed certificate used by local runs.
They are not secret and are not used anywhere else.
