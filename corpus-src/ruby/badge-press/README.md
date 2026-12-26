# badge-press

Prints conference badges. Each badge carries a signed line the door scanners
check, and the attendee data behind it is sealed until the event starts.

## Running

```
bundle install
bundle exec ruby bin/badge-press --config config/badge-press.yml
```

Requires OpenSSL 3.5 or newer and libsodium 1.0.18 or newer. Earlier OpenSSL
releases have no ML-KEM, ML-DSA or SLH-DSA.

## Layout

| Path                             | What lives there                           |
| -------------------------------- | ------------------------------------------ |
| `bin/badge-press`                | entry point                                |
| `lib/badge_press/sealer.rb`      | attendee record AEAD                       |
| `lib/badge_press/trays.rb`       | record trays, resolved by config name      |
| `lib/badge_press/identity.rb`    | the three classical keys of a press        |
| `lib/badge_press/programme.rb`   | signatures over the printed programme      |
| `lib/badge_press/venue_link.rb`  | key agreement with the venue               |
| `lib/badge_press/listener.rb`    | TLS context for the door scanners          |
| `lib/badge_press/desk_login.rb`  | desk passwords                             |
| `lib/badge_press/fingerprint.rb` | names and tags for printed badges          |
| `lib/badge_press/kiosk_box.rb`   | bundles for the reprint kiosks             |
| `lib/badge_press/codes.rb`       | pickup codes and scanner tokens            |
| `lib/badge_press/settings.rb`    | the config reader                          |

## Programme signatures

The printed programme is archived with the proceedings, so it is signed with
ML-DSA and countersigned with SLH-DSA.

## Test material

`keys/` holds throwaway keys and a self-signed certificate for the local
integration tests. They are not secret and are not used anywhere else.
