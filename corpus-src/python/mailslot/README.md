# mailslot

A sealed drop box for a newsroom. Sources leave a slip and get a claim ticket;
editors open the trays they hold a key for.

## Running

```
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/pip install -e .
.venv/bin/mailslot --config config/mailslot.yaml
```

## Layout

| Path                          | What lives there                              |
| ----------------------------- | --------------------------------------------- |
| `src/mailslot/daemon.py`      | entry point                                   |
| `src/mailslot/envelope.py`    | sealing slips at rest                         |
| `src/mailslot/trays.py`       | trays, resolved by config name                |
| `src/mailslot/courier.py`     | slips sealed to one editor, and offline sheets |
| `src/mailslot/identity.py`    | the two long-lived keys of a slot             |
| `src/mailslot/passphrase.py`  | editor passphrases                            |
| `src/mailslot/ledger.py`      | names and checksums for the intake ledger     |
| `src/mailslot/tickets.py`     | claim tickets and editor sessions             |
| `src/mailslot/settings.py`    | the flat YAML subset the daemon reads         |

## Deployment

`deploy/values.yaml` holds the Helm values; anything under `crypto` is rendered
into the ConfigMap and overrides the image defaults.

## Test material

`secrets/` holds throwaway keys and a self-signed certificate for the local
integration tests. They are not secret and are not used anywhere else.
