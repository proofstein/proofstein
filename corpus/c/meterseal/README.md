# meterseal

Sealing layer of a smart meter's firmware. Seals reading frames for the
concentrator, signs the daily total, and checks a firmware image before it is
installed.

## Building

```
make
make check
```

Requires Mbed TLS 3.6 with its default configuration, which includes the PSA
Crypto core and LMS verification. `make check` runs one cycle on the build host.

## Layout

| Path               | What lives there                                  |
| ------------------ | ------------------------------------------------- |
| `src/main.c`       | one meter cycle, start to finish                   |
| `src/seal.c`       | reading frame AEAD                                 |
| `src/links.c`      | concentrator links, resolved by config name        |
| `src/identity.c`   | the two keys a meter carries                       |
| `src/agree.c`      | link key agreement and derivation                  |
| `src/tag.c`        | tags for the wired bus                             |
| `src/firmware.c`   | firmware manifest verification                     |
| `src/digest.c`     | firmware image digests                             |
| `src/backhaul.c`   | TLS settings of the cellular backhaul              |
| `src/pairing.c`    | display pairing                                    |
| `src/config.c`     | the flat `key = value` config reader               |

## Firmware manifests

A meter stays on the wall for fifteen years, longer than anyone would trust a
signing key based on elliptic curves today, so manifests carry an LMS signature.
`firmware/` holds one signed manifest; its public key is compiled in from
`include/ms_release_key.h`.

## Test material

`keys/` holds throwaway keys and a self-signed certificate used on the bench.
They are not secret and are not used anywhere else. The key behind
`firmware/manifest.sig` was used once and thrown away.
