# gatehouse

Issues visitor passes for a building, seals them for the turnstiles, and signs
the day sheet each gate downloads.

## Running

```
go build ./...
./gatehouse -config configs/gatehouse.yaml
```

The service speaks plain HTTP on loopback. The gates connect through the edge
config in `deploy/haproxy.cfg`.

## Layout

| Path                | What lives there                                   |
| ------------------- | -------------------------------------------------- |
| `cmd/gatehouse`     | entry point                                        |
| `internal/sealing`  | the AEADs a pass can be sealed with                |
| `internal/passes`   | pass stores, resolved by config name, and codes    |
| `internal/signing`  | the keys the gatehouse carries                     |
| `internal/uplink`   | key agreement with the site controller             |
| `internal/pin`      | visitor PIN hashing                                |
| `internal/audit`    | digests and tags for the audit trail               |
| `internal/config`   | the small YAML subset the service reads            |
| `internal/floor`    | opening hours and signage                          |

## Site controller link

The visitor list stays sensitive for years after a visit, so the link to the
site controller agrees its key with ML-KEM and X25519 side by side.

## Test material

`testdata/` holds throwaway keys and a self-signed certificate used by the
integration tests. They are not secret and are not used anywhere else.
