# fieldpass

Offline access passes for field crews. The app keeps a crew member's passes on
the phone, seals them, and shows a signed pass at a site gate that may have no
network.

## Building

```
gradle build
gradle run --args=config/fieldpass.properties
```

The code under `device/` is compiled against the Android 17 framework classes
published as `org.robolectric:android-all` and against AndroidX Security. No
Android SDK is needed and no APK is produced. `gradle run` exercises the JDK and
Bouncy Castle code only; the code under `device/` needs a phone to run.

## Layout

| Path                      | What lives there                                    |
| ------------------------- | --------------------------------------------------- |
| `App.kt`                  | entry point for the desktop check                   |
| `crypto/Envelope.kt`      | pass sealing                                        |
| `crypto/GateLink.kt`      | key agreement with a site gate                      |
| `crypto/Beacon.kt`        | sealing for the short-range gate beacon             |
| `crypto/Pin.kt`           | unlock PIN stretching                               |
| `crypto/Fingerprint.kt`   | pass references                                     |
| `crypto/DispatchKey.kt`   | the key the dispatch office verifies                |
| `device/`                 | Android Keystore keys and AndroidX encrypted files  |
| `store/`                  | pass stores, resolved by config name, and gate codes |
| `ui/`                     | screens and labels                                  |

## Gate link

A gate records everything it hears, and a crew's movements stay sensitive for
years, so the gate link agrees its key with ML-KEM.

## Test material

`keys/` holds throwaway keys and a self-signed certificate for the local
integration tests. They are not secret and are not used anywhere else.
