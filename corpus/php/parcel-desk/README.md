# parcel-desk

Runs the parcel desk of an office building: seals the notes that come with a
parcel, signs handover slips, and passes manifests to the couriers.

## Running

```
composer install
php bin/parcel-desk --config=config/parcel-desk.ini
```

Requires PHP 8.4 or newer with the `openssl` and `sodium` extensions. Earlier
releases cannot generate X25519 keys through `openssl_pkey_new`.

## Layout

| Path                 | What lives there                                   |
| -------------------- | -------------------------------------------------- |
| `bin/parcel-desk`    | entry point                                        |
| `src/Sealing.php`    | sealing of parcel records                          |
| `src/Shelf.php`      | shelves, resolved by config name                   |
| `src/Keys.php`       | the keys the desk carries                          |
| `src/Courier.php`    | key agreement with the couriers and their manifests |
| `src/Reference.php`  | parcel references and handover notes               |
| `src/Pin.php`        | locker PINs and the backup key                     |
| `src/Code.php`       | pickup codes and scanner tokens                    |
| `src/Settings.php`   | the ini file the desk reads                        |

## Edge

`deploy/apache.conf` is the virtual host in front of the desk. Manifests name
people and addresses, so its key exchange is a post-quantum hybrid; PHP's own
extensions offer no post-quantum algorithm.

## Test material

`keys/` holds throwaway keys and a self-signed certificate for the local
integration tests. They are not secret and are not used anywhere else.
