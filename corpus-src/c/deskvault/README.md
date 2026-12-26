# deskvault

Keeps a department's shared credentials on Windows workstations. Seals each
item, signs the item list, and agrees a key with the sync server.

## Building

```
make CRYPT_BLOWFISH_SRC=<path to the crypt_blowfish 1.3 source>
make check
```

The program is cross-compiled with mingw-w64 and uses the cryptography Windows
ships: CNG, CryptoAPI and Schannel. The operator password hash is bcrypt from
Openwall's crypt_blowfish 1.3, which Windows does not have.

`make check` does not run the program. It reads the import table of
`deskvault.exe` and fails unless the program is linked against the system
libraries it needs. Running it takes Windows 11 24H2 or newer, the first
release whose CNG has ML-KEM and ML-DSA.

## Layout

| Path                      | What lives there                              |
| ------------------------- | --------------------------------------------- |
| `src/main.c`              | entry point                                    |
| `src/seal.c`              | item AEAD                                      |
| `src/shelves.c`           | item shelves, resolved by config name          |
| `src/identity.c`          | the three keys of a workstation                |
| `src/sync_key.c`          | sync server key agreement                      |
| `src/digest.c`            | item identifiers                               |
| `src/legacy_export.c`     | export files for the 2012 version              |
| `src/sync_channel.c`      | TLS credentials for the sync server            |
| `src/operator_password.c` | operator password hash                         |
| `src/pairing.c`           | pairing with a second workstation              |
| `src/cng_status.c`        | CNG handle and status helpers                  |
| `src/config.c`            | the flat `key = value` config reader           |

## Two things called bcrypt

`bcrypt.h` and the `BCrypt` functions are Microsoft's CNG interface. The
operator password hash is the other one, and is reached through `ow-crypt.h`.

## Test material

`keys/` holds throwaway keys and a self-signed certificate for the sync server
tests. They are not secret and are not used anywhere else.
