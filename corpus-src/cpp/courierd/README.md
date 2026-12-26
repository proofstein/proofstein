# courierd

Dispatch daemon for a parcel courier. Seals the delivery manifests the vans
carry, signs proofs of delivery, and agrees a key with each depot.

## Building

```
make
make check
```

Requires OpenSSL 3.5 or newer and Botan 3.6 or newer. Earlier releases of
either have no ML-KEM.

## Layout

| Path                  | What lives there                                 |
| --------------------- | ------------------------------------------------ |
| `src/main.cpp`        | entry point                                       |
| `src/seal.cpp`        | manifest AEAD (OpenSSL)                           |
| `src/outbox.cpp`      | outboxes, resolved by config name                 |
| `src/identity.cpp`    | the dispatcher's classical keys (OpenSSL)         |
| `src/tls.cpp`         | the handheld listener (OpenSSL)                   |
| `src/proof.cpp`       | proof of delivery and manifest signatures (Botan) |
| `src/depot.cpp`       | depot key agreement (Botan)                       |
| `src/archive.cpp`     | archive seals (Botan)                             |
| `src/spool.cpp`       | the offline spool in the van (Botan)              |
| `src/driver.cpp`      | driver PINs and hand-over codes (Botan)           |
| `src/fingerprint.cpp` | manifest fingerprints                             |
| `src/config.cpp`      | the flat `key = value` config reader              |

## Why two libraries

The handhelds and the depots terminate TLS with OpenSSL, and so does the
dispatcher. Everything that is kept for longer than a delivery round uses Botan,
which also has the stateful hash-based seal the archive asks for.

## Test material

`keys/` holds throwaway keys and a self-signed certificate used by the local
integration tests. They are not secret and are not used anywhere else.
