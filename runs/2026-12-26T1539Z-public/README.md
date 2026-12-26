# 2026-12-26T1539Z, public corpus

|  |  |
|---|---|
| date | 2026-12-26T15:39:13Z |
| corpus commit | `681118c`, tree clean |
| assets | 393 |

## How each tool was run

Both corpora were built with `tools/build-all.sh` in the image of `tools/build.Dockerfile` (image id `sha256:eeb368d3c59443c3d820a0cbcf268eb2a8d65742c2913b942bc8095b3cb7ce5e`), 17 of 17 projects each. The generators other than cdxgen ran in that image through `harness/in-image.sh`, which mounts the project, this repository and the tool binaries read-only. cdxgen ran from its own images through `tools/cdxgen-docker.sh`.

**cdxgen 12.8.2** writes CycloneDX itself: `tools/cdxgen-docker.sh --json-pretty --include-crypto -o <output> <project>`, in `ghcr.io/cyclonedx/cdxgen@sha256:d2a9f784c6d3d71a9d143dd69e6ca43fdb340282b1e43d1b99ad07e9321a4783`. It records source files in `properties[].SrcFile`, without line numbers.

**cdxgen 13.8.0** writes CycloneDX itself, with the arguments of cdxgen 12.8.2 and `--spec-version=1.6`, in `ghcr.io/cdxgen/cdxgen@sha256:2bbfeffaa64801cac126e60441acaf8ceedd8eb939b32c3dad15519dce3ef5c6`, through `harness/cdxgen-own-dir.sh`, which gives each project its own output directory.

**pqprobe 5.4.4** writes CycloneDX itself: `pqprobe static --output cbom scan .` from the project root, exit 1 accepted.

**cryptoscan 1.5.0** (release tarball, checksum verified) writes CycloneDX itself: `cryptoscan scan . --format cbom --no-color`, exit 1 accepted, and again with `--include-quantum-safe`. By default it omits the findings it classes as quantum-safe, AES and the SHA-2 family among them.

**cbomkit-theia 1.1.2** (built in the build image) writes CycloneDX itself: `cbomkit-theia dir .`. It reads certificates, keys, `java.security` and OpenSSL configuration, and no source code.

**Opengrep 2.0.0** (`opengrep_linux_x86`, cosign signature verified) has no CycloneDX output. `harness/opengrep-cbom.sh` runs it with the 115 rules of the archived opengrep-rules set whose metadata names a cryptographic CWE (`harness/select_rules.py`), rule set digest `24c584c1244f8dc0` (`harness/ruleset-digest.sh`), and writes one component per result, named after its rule, at the reported file and line. The rules are not committed here.

**CodeQL 2.27.5** (bundle, checksum verified) has no CycloneDX output. `harness/codeql-cbom.sh` builds a database with `--build-mode=none` for each language of a project that has an inventory query, and writes one component per result, named after its algorithm, at its location. The queries are `experimental/cryptography/inventory/new_models/AllCryptoAlgorithms.ql` for C/C++ and Python, and every `experimental/quantum/InventorySlices/Known*Algorithm.ql` for Java. `badge-press`, `claims-desk`, `fieldpass`, `flintlog`, `gatehouse`, `parcel-desk`, `sealbox`, `session-broker` and `turnstile` contain none of these languages and have no document.

## Scores

| tool | scored assets | detection rate | claim precision | false positives |
|---|---|---|---|---|
| cdxgen 12.8.2 | 393 | 3% (13/393) | 13% (8/61) | 2 |
| cdxgen 13.8.0 | 393 | 8% (32/393) | 34% (27/79) | 0 |
| pqprobe 5.4.4 | 393 | 100% (393/393) | 59% (450/765) | 0 |
| cryptoscan 1.5.0, `--include-quantum-safe` | 393 | 50% (196/393) | 38% (198/527) | 47 |
| cryptoscan 1.5.0 | 393 | 38% (149/393) | 34% (153/454) | 45 |
| CodeQL 2.27.5 | 181 | 9% (17/181) | 40% (17/42) | 1 |
| cbomkit-theia 1.1.2 | 393 | 12% (48/393) | 75% (100/133) | 0 |
| Opengrep 2.0.0 | 393 | 0% (1/393) | 11% (1/9) | 0 |

Full tables in `results/results.md`.

## By language

| language | cdxgen 12.8.2 | cdxgen 13.8.0 | pqprobe 5.4.4 | cryptoscan 1.5.0, `--include-quantum-safe` | cryptoscan 1.5.0 | CodeQL 2.27.5 | cbomkit-theia 1.1.2 | Opengrep 2.0.0 |
|---|---|---|---|---|---|---|---|---|
| c | 0% (0/67) | 4% (3/67) | 100% (67/67) | 39% (26/67) | 31% (21/67) | 7% (5/67) | 12% (8/67) | 0% (0/67) |
| cpp | 0% (0/23) | 4% (1/23) | 100% (23/23) | 48% (11/23) | 43% (10/23) | 0% (0/23) | 9% (2/23) | 0% (0/23) |
| csharp | 12% (3/25) | 28% (7/25) | 100% (25/25) | 64% (16/25) | 52% (13/25) | -- | 12% (3/25) | 0% (0/25) |
| go | 2% (1/44) | 7% (3/44) | 100% (44/44) | 52% (23/44) | 32% (14/44) | 0% (0/19) | 14% (6/44) | 2% (1/44) |
| java | 8% (2/25) | 8% (2/25) | 100% (25/25) | 64% (16/25) | 52% (13/25) | 28% (7/25) | 8% (2/25) | 0% (0/25) |
| javascript | 10% (5/48) | 15% (7/48) | 100% (48/48) | 52% (25/48) | 40% (19/48) | -- | 12% (6/48) | 0% (0/48) |
| kotlin | 0% (0/23) | 4% (1/23) | 100% (23/23) | 52% (12/23) | 39% (9/23) | -- | 13% (3/23) | 0% (0/23) |
| php | 0% (0/25) | 4% (1/25) | 100% (25/25) | 32% (8/25) | 20% (5/25) | -- | 12% (3/25) | 0% (0/25) |
| python | 4% (2/47) | 9% (4/47) | 100% (47/47) | 51% (24/47) | 36% (17/47) | 11% (5/47) | 13% (6/47) | 0% (0/47) |
| ruby | 0% (0/26) | 4% (1/26) | 100% (26/26) | 54% (14/26) | 42% (11/26) | -- | 12% (3/26) | 0% (0/26) |
| rust | 0% (0/18) | 6% (1/18) | 100% (18/18) | 56% (10/18) | 39% (7/18) | -- | 17% (3/18) | 0% (0/18) |
| zig | 0% (0/22) | 5% (1/22) | 100% (22/22) | 50% (11/22) | 45% (10/22) | -- | 14% (3/22) | 0% (0/22) |

## False positives

cdxgen 13.8.0, pqprobe 5.4.4, cbomkit-theia 1.1.2 and Opengrep 2.0.0: none.

cryptoscan 1.5.0, in both modes: 45 phantom algorithms.

* `LMS` at `badge-press/lib/badge_press/ribbons.rb:13`, a negative case (METHODOLOGY.md §4)
* `PBKDF2` at `badge-press/lib/badge_press/features.rb:11`, a negative case (METHODOLOGY.md §4)
* `SHA-1` at `badge-press/lib/badge_press/floor_plan.rb:9`, a negative case (METHODOLOGY.md §4)
* `bcrypt` at `badge-press/lib/badge_press/usage.rb:14`, a negative case (METHODOLOGY.md §4)
* `DH` at `beacon-relay/deploy/nginx.conf:23`
* `FN-DSA` at `beacon-relay/ops/health/api.py:21`, a negative case (METHODOLOGY.md §4)
* `3DES` at `claims-desk/Desk/Switches.cs:18`, a negative case (METHODOLOGY.md §4)
* `bcrypt` at `claims-desk/Desk/HelpText.cs:15`, a negative case (METHODOLOGY.md §4)
* `scrypt` at `claims-desk/Desk/Letters.cs:1`, a negative case (METHODOLOGY.md §4)
* `3DES` at `courierd/src/usage.cpp:18`, a negative case (METHODOLOGY.md §4)
* `MD5` at `courierd/src/routes.cpp:8`, a negative case (METHODOLOGY.md §4)
* `SHA-1` at `courierd/tests/data/labels.yaml:10`, a negative case (METHODOLOGY.md §4)
* `SHA-1` at `deskvault/src/rows.c:10`, a negative case (METHODOLOGY.md §4)
* `XMSS` at `deskvault/src/features.c:21`, a negative case (METHODOLOGY.md §4)
* `Argon2` at `fieldpass/src/main/kotlin/io/proofstein/fieldpass/ui/AboutText.kt:15`, a negative case (METHODOLOGY.md §4)
* `Blowfish` at `fieldpass/src/main/kotlin/io/proofstein/fieldpass/ui/Switches.kt:13`, a negative case (METHODOLOGY.md §4)
* `MD5` at `fieldpass/src/main/kotlin/io/proofstein/fieldpass/md5/TileIndex.kt:8`, a negative case (METHODOLOGY.md §4)
* `SLH-DSA` at `fieldpass/src/main/kotlin/io/proofstein/fieldpass/ui/PreviewGate.kt:12`, a negative case (METHODOLOGY.md §4)
* `3DES` at `flintlog/src/rounding.zig:8`, a negative case (METHODOLOGY.md §4)
* `FN-DSA` at `flintlog/src/labels.zig:13`, a negative case (METHODOLOGY.md §4)
* `LMS` at `flintlog/src/lms.zig:4`, a negative case (METHODOLOGY.md §4)
* `RC4` at `flintlog/src/labels.zig:12`, a negative case (METHODOLOGY.md §4)
* `RSA` at `flintlog/src/help.zig:12`, a negative case (METHODOLOGY.md §4)
* `SHA-1` at `flintlog/src/mast.zig:7`, a negative case (METHODOLOGY.md §4)
* `SLH-DSA` at `flintlog/src/limits.zig:12`, a negative case (METHODOLOGY.md §4)
* `XMSS` at `flintlog/src/limits.zig:15`, a negative case (METHODOLOGY.md §4)
* `SLH-DSA` at `gatehouse/internal/flags/flags.go:18`, a negative case (METHODOLOGY.md §4)
* `scrypt` at `gatehouse/cmd/gatehouse/help.go:17`, a negative case (METHODOLOGY.md §4)
* `Weak Certificate Signature (SHA-1)` at `ledger-svc/deploy/jvm.options:13`
* `MD5` at `mailslot/src/mailslot/desks.py:10`, a negative case (METHODOLOGY.md §4)
* `RSA` at `mailslot/src/mailslot/notices.py:11`, a negative case (METHODOLOGY.md §4)
* `SHA-1` at `mailslot/tests/data/intake.yaml:10`, a negative case (METHODOLOGY.md §4)
* `SLH-DSA` at `mailslot/src/mailslot/switches.py:12`, a negative case (METHODOLOGY.md §4)
* `MD5` at `meterseal/src/tariff.c:10`, a negative case (METHODOLOGY.md §4)
* `ML-DSA` at `meterseal/src/features.c:20`, a negative case (METHODOLOGY.md §4)
* `3DES` at `parcel-desk/src/Switches.php:17`, a negative case (METHODOLOGY.md §4)
* `SLH-DSA` at `parcel-desk/src/Switches.php:18`, a negative case (METHODOLOGY.md §4)
* `scrypt` at `parcel-desk/src/Help.php:23`, a negative case (METHODOLOGY.md §4)
* `FN-DSA` at `session-broker/src/attest.ts:41`
* `LMS` at `session-broker/src/lms.ts:49`, a negative case (METHODOLOGY.md §4)
* `bcrypt` at `tinyattest/src/win_cng.c:15`
* `Argon2` at `turnstile/src/labels.js:10`, a negative case (METHODOLOGY.md §4)
* `SHA-1` at `turnstile/src/crowd.js:9`, a negative case (METHODOLOGY.md §4)
* `XMSS` at `turnstile/src/labels.js:11`, a negative case (METHODOLOGY.md §4)
* `bcrypt` at `turnstile/src/usage.js:13`, a negative case (METHODOLOGY.md §4)

cryptoscan 1.5.0, `--include-quantum-safe`: two more phantom algorithms.

* `AES` at `gatehouse/internal/flags/flags.go:17`, a negative case (METHODOLOGY.md §4)
* `AES` at `mailslot/src/mailslot/switches.py:11`, a negative case (METHODOLOGY.md §4)

cdxgen 12.8.2: two phantom algorithms.

* `des` at `claims-desk/Desk/DesClient.cs`, a negative case (METHODOLOGY.md §4)
* `rc4` at `claims-desk/Desk/DesClient.cs`, a negative case (METHODOLOGY.md §4)

CodeQL 2.27.5: one phantom algorithm.

* `DSA` at `ledger-svc/src/main/java/io/proofstein/ledger/crypto/BlockSeal.java:38`

127 of 127 documents were schema-valid. No document pointed at a file outside its project.
