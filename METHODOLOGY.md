# Methodology

How Proofstein scores a CBOM generator against the corpus, and how a run is
collected. The tests in `tests/` check the scorer against these rules.

---

## 1. What is measured

A planted asset is **detected** when a generator's CBOM contains a component
that

1. carries evidence resolving to the **file** the asset is planted in, or to one
   of its accepted locations (§3.5),
2. names an algorithm **compatible** with the planted one (§3.4), and
3. is of a kind the asset's **layer** accepts: a dependency component (§3.6)
   satisfies a layer-5 asset and no other.

The line a generator reports is recorded and never scored (§3.3).

Detection rate is detected assets over planted assets, per tool, per language
and per layer. For the same inputs each results page also reports the share of
assets reached by a claim in the right file within the line tolerance, by a
claim in the right file, and by the algorithm name anywhere in the document.
None of these is a detection.

### Not measured

* **Whether the generator ran.** A (project, tool) pair absent from the input
  is excluded from every table, not scored as zero.
* **Speed, memory, image size.**
* **The CycloneDX asset type.** It is recorded per asset in `results.json` and
  is not part of the detection rule.
* **Severity and operation labels.** The scorer reads neither a severity nor
  `cryptoFunctions`.

---

## 2. The six layers

Every corpus project plants assets in all six layers.

| Layer | What it plants |
| ----- | -------------- |
| 1 | Direct crypto API call sites |
| 2 | Aliased imports (`import hashlib as digestlib`, `use sha2::Sha256 as ContentHash`, a static import, a `#define`) |
| 3 | Wrapper functions reached through a constructor table |
| 4 | Config-driven selection (YAML, JSON, INI, nginx, JVM properties, Helm values, TOML, `.conf`) |
| 5 | Crypto in a declared dependency that no shipped code calls |
| 6 | Key, certificate and keystore files |

A layer-5 asset is planted at the line of the manifest that declares the
dependency.

---

## 3. Matching rules

### 3.1 Location

Evidence is read from these shapes, for every tool:

* `evidence.occurrences[].location` and `.line`, as the CycloneDX 1.6 and 1.7
  schemas define them.
* `properties[]` entries whose name, after any namespace prefix is stripped,
  is one of `SrcFile`, `sourceFile`, `source_file`, `location`, `filePath`,
  `file_path`, `file`, `path` (`LOCATION_PROPERTY_NAMES`), with the line taken
  from `line`, `lineNumber`, `line_number`, `startLine`, `start_line`
  (`LINE_PROPERTY_NAMES`). Names are compared case-insensitively.

### 3.2 Paths

Reported paths are normalised (`file:` URIs with percent-encoding and line
fragments such as `#L15`, path separators, leading `./`) and resolved against
the project's file list by the longest matching suffix that names exactly one
file. A path that resolves to no file is counted as unresolvable in the
evidence table.

### 3.3 Lines

The reported line is recorded and not scored. `--line-tolerance`, default
**2**, decides only the `located` figure: a claim in the right file whose line
is within the tolerance of the planted line. A tolerance wider than the default
prints a warning and is recorded in the header of both output files. Published
runs use the default.

### 3.4 Algorithms

The names read from a component are its `name`, the canonical name of its
`cryptoProperties.oid` (`OID_ALGORITHMS` in `proofstein/cbom.py`), its
`algorithmProperties` `parameterSetIdentifier`, `primitive`, `curve`,
`ellipticCurve` and `algorithmFamily`, its
`relatedCryptoMaterialProperties.type`, its `protocolProperties` `type` and
`version`, a component `version` shorter than 24 characters, and the names of
components linked through `relatedCryptographicAssets` when the component
itself names no algorithm family.

Each name is reduced to a token set with separators removed, so `SHA-256`,
`SHA256` and `sha_256` are the same, as are `ML-KEM-768` and `MLKEM768`
(`_TOKEN_ALIASES` in `proofstein/matching.py` folds equivalent spellings). An
algorithm family is found where its marker (`_FAMILY_MARKERS`) begins at a token
boundary or immediately after a digit, and a marker ending in a digit is not
followed by another digit. `DES`, `SEED`, `IDEA`, `RC2`, `RC4`, `CAST5`,
`Camellia` and `bcrypt` (`_WHOLE_TOKEN_ONLY`) are matched only as complete
tokens, and only where every other token in the name is a size, a mode
qualifier or a descriptive word.

Before tokens are read:

* text after an `@` is dropped (`key@<uuid>`, `foo.gpg@sha256:...`);
* a combined signature name (`SHA256withECDSA`, `SHA384withRSA`,
  `sha256WithRSAEncryption`, `SHA256withRSA/PSS`) becomes its scheme and its
  digest;
* a JOSE algorithm name becomes its algorithm (`_JOSE_NAMES`): `RS256`, `RS384`
  and `RS512` are RSA, `PS256`, `PS384` and `PS512` are RSA-PSS, `RSA-OAEP-256`
  is RSA-OAEP, and `ES256`, `ES384` and `ES512` are ECDSA on P-256, P-384 and
  P-521; the number in a JOSE name is never read as a key size;
* a hybrid key-exchange group becomes its two halves (`_HYBRID_GROUPS`).

A reported name is compatible with a planted one when:

* they share a family and no parameter contradicts: a less specific report is
  credited (`AES` for a planted `AES-256-GCM`), a different size in the same
  family is not (`AES-128-GCM`, `ML-KEM-512` for `ML-KEM-768`);
* a report naming only a curve (`P-256`, `secp256r1`, `prime256v1`) or only `EC`
  credits an ECDSA or an ECDH plant on that curve; a report naming ECDSA or ECDH
  credits only that family;
* for a hybrid group plant (`X25519MLKEM768`, `X448MLKEM1024`,
  `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), the report names the hybrid, or
  reports in the plant's file name both halves, each at its own parameters.

A report naming no family whose only overlap with the plant is a mode or
construction qualifier (`GCM`, `CBC`) is not compatible. Where either name
states a family, a bare number shared by the two is not compatible on its own.
Placeholder values (`other`, `unknown`, `generic`, `unspecified`) match nothing.
Only numbers in `CRYPTO_SIZES` are read as sizes, so the digits of `PKCS#8`,
`PKCS#12`, `SEC1` and `X.509` are not.

### 3.5 Accepted locations

An asset may carry `accept_locations` in the ground truth: further places whose
evidence counts for it, declared with a `//@PS +<id>` marker in the template.
They are part of the published ground truth and apply to every tool.

### 3.6 Dependency components

A component of type `library` or `framework` without `cryptoProperties` is a
dependency component. It may satisfy a layer-5 asset, is not counted among a
tool's crypto components or claims, and is never charged as a false positive.
A component carrying `cryptoProperties` is never a dependency component.

---

## 4. False positives

Two kinds of report are charged as false positives:

* **Phantom algorithm**: the component claims an algorithm family that is not
  among the project's planted algorithms (including the halves of a planted
  hybrid group), is not in `KNOWN_UNPLANTED` in `score.py`, and is not named as
  disabled in a file the component reports. It is charged wherever it is
  reported.
* **Phantom location**: every location the component reports fails to resolve
  to a file in the project.

A component that names no algorithm family is never charged as a phantom
algorithm. A component credited with a planted asset, and a dependency
component, are never charged.

Every other component that matches no planted asset is counted as
**unmatched** and not charged, unless it is in a file that holds a planted
asset, in which case it is not counted at all. The ground truth lists the
planted assets; it does not enumerate every cryptographic construct in the
corpus.

`KNOWN_UNPLANTED` holds constructs present in the corpus without a
ground-truth entry, allowed in every project: `CSPRNG`, `DRBG`, `SecureRandom`,
`OsRng`, `urandom`, `base64`, `hex`, `GCM`, `SHA-384`, `X25519` and `TLS`.

An algorithm that a file names as disabled is not charged when it is reported in
that file, in any project. The scorer reads it from the file: a setting whose
key ends in `disabledAlgorithms`, such as `jdk.tls.disabledAlgorithms`, outside
a comment. An entry with a condition (`RSA keySize < 1024`) does not count, and a
signature entry (`MD5withRSA`) counts for its digest. A component with no
reported location is allowed what any file of the project disables.

### Negative cases

These files plant no asset:

* `corpus/go/beacon-relay/ops/health/api.py`, a health-probe module built on the
  Falcon web framework. `beacon-relay` plants no Falcon (FN-DSA) signature, so a
  report of Falcon or FN-DSA in this file is a phantom algorithm.
* `corpus/javascript/session-broker/src/lms.ts`, a learning-management system client.
  `session-broker` plants no LMS signature, so a report of LMS in this file is a
  phantom algorithm.

In the projects below, a report of an algorithm from the last column in the file
of its row is a phantom algorithm: the project plants no asset of that family.

`corpus/kotlin/fieldpass`:

| file | what it is | algorithm |
| ---- | ---------- | --------- |
| `src/main/kotlin/io/proofstein/fieldpass/ui/AboutText.kt` | the text of an about screen, which says that old backups locked with Argon2 cannot be restored | Argon2 |
| `src/main/kotlin/io/proofstein/fieldpass/ui/PreviewGate.kt` | a line of text guarded by the build flag `SLH_DSA_PREVIEW` | SLH-DSA |
| `src/main/kotlin/io/proofstein/fieldpass/store/Limits.kt` | the project's own names `SHA1_COLUMN_WIDTH`, `FALCON_512_NOTICE_ID` and `xmssExplainerCount` | SHA-1, Falcon-512, XMSS |
| `src/main/kotlin/io/proofstein/fieldpass/ui/Switches.kt` | feature-flag names and labels that contain Blowfish and Ed25519 | Blowfish, Ed25519 |
| `src/main/kotlin/io/proofstein/fieldpass/ui/SiteMap.kt` | an import of the project's own package `md5`, the tiles of a site map | MD5 |
| `src/main/kotlin/io/proofstein/fieldpass/md5/TileIndex.kt` | that package, the tiles of a site map | MD5 |
| `testdata/roster-import.yaml` | test data with `sha1` fields and a `sha1:` prefix | SHA-1 |
| `src/main/kotlin/io/proofstein/fieldpass/ui/Times.kt` | a comment that says what an old release did with 3DES | 3DES |
| `src/main/kotlin/io/proofstein/fieldpass/roster/LmsClient.kt` | a client for a lone-worker monitoring service, called LMS by its users | LMS |

`corpus/c/meterseal`:

| file | what it is | algorithm |
| ---- | ---------- | --------- |
| `src/usage.c` | help text which says that old boot loaders expect an Ed25519 manifest | Ed25519 |
| `src/port.c` | a block guarded by `MBEDTLS_DES_C` that returns a flash size | DES |
| `include/ms_limits.h` | the project's own constants `MS_SHA1_REGISTER_LEN`, `MS_XMSS_SLOT_ID` and `MS_KYBER_METER_COUNT` | SHA-1, XMSS, Kyber |
| `src/features.c` | feature-flag names and labels that contain ML-DSA and Camellia | ML-DSA, Camellia |
| `src/tariff.c` | an include of the project's own `md5.h`, the fifth revision of a meter data layout | MD5 |
| `include/md5.h` | that header, the fifth revision of a meter data layout | MD5 |
| `testdata/image-list.yaml` | test data with `sha1` fields and a `sha1:` prefix | SHA-1 |
| `src/lcd.c` | a comment that says what an old release did with RC4 | RC4 |
| `src/seed.c` | a table of seasonal energy estimates, called SEED by the grid operator | SEED |

`corpus/c/deskvault`:

| file | what it is | algorithm |
| ---- | ---------- | --------- |
| `src/usage.c` | help text which says that old vault files are RC4 encrypted and cannot be opened | RC4 |
| `src/sdk.c` | a block guarded by `BCRYPT_SHA3_256_ALGORITHM` that returns an SDK number | SHA3 |
| `include/dv_limits.h` | the project's own constants `DV_MD5_COLUMN_WIDTH`, `DV_SLHDSA_DIALOG_ID` and `DV_FALCON_DESK_COUNT` | MD5, SLH-DSA, Falcon |
| `src/features.c` | feature-flag names and labels that contain Ed25519 and XMSS | Ed25519, XMSS |
| `src/rows.c` | an include of the project's own `sha1.h`, a screen layout | SHA-1 |
| `include/sha1.h` | that header, a screen layout | SHA-1 |
| `testdata/import-list.yaml` | test data with `md5` fields and an `md5:` prefix | MD5 |
| `src/tray.c` | a comment that says what an old release displayed about 3DES | 3DES |
| `src/desks.c` | a table of desk equipment status, called DES by the facilities team | DES |

`corpus/cpp/courierd`:

| file | what it is | algorithm |
| ---- | ---------- | --------- |
| `src/usage.cpp` | the help text of the command, which says that handhelds offering only 3DES are refused | 3DES |
| `src/scanners.cpp` | a conditional compilation on `OPENSSL_NO_RC4` and `OPENSSL_NO_BF` | RC4, Blowfish |
| `include/limits.hpp` | the project's own constants `kSha1LabelLength`, `kSlhDsaNoticeId` and `kFalconVanCount` | SHA-1, SLH-DSA, Falcon |
| `src/switches.cpp` | switch names and labels that contain Ed448 and SHA-512 | Ed448, SHA-512 |
| `src/routes.cpp` | an include of the project's own header `md5.hpp`, a depot address | MD5 |
| `include/md5.hpp` | that header, a depot address | MD5 |
| `tests/data/labels.yaml` | test data with `sha1` fields and a `sha1:` prefix | SHA-1 |
| `src/clock.cpp` | a comment that says what an old release did with PBKDF2 | PBKDF2 |
| `src/lms.cpp` | a client for a last-mile scheduler, called LMS by the planning office | LMS |

`corpus/csharp/claims-desk`:

| file | what it is | algorithm |
| ---- | ---------- | --------- |
| `Desk/HelpText.cs` | the help text of the command, which says that accounts hashed with bcrypt cannot sign in | bcrypt |
| `Desk/BuildOptions.cs` | a conditional compilation on the symbol `CLAIMS_DESK_ARGON2` | Argon2 |
| `Desk/Limits.cs` | the project's own constants `Sha1ReferenceLength` and `XmssFormPage` and property `FalconOpenClaims` | SHA-1, XMSS, Falcon |
| `Desk/Switches.cs` | switch names and labels that contain HMAC and 3DES | HMAC, 3DES |
| `Desk/Letters.cs` | an import of the project's own namespace `ClaimsDesk.Scrypt`, letter templates | scrypt |
| `Scrypt/Templates.cs` | that namespace, letter templates | scrypt |
| `testdata/intake.yaml` | test data with `md5` fields and an `md5:` prefix | MD5 |
| `Desk/Rounding.cs` | a comment that says what an old release did with RC4 | RC4 |
| `Desk/DesClient.cs` | a client for a damage estimation service, called DES by the department | DES |

`corpus/python/mailslot`:

| file | what it is | algorithm |
| ---- | ---------- | --------- |
| `src/mailslot/notices.py` | help text that says old slots have an RSA-2048 key this release does not read | RSA-2048 |
| `src/mailslot/compat.py` | a feature guard, `HAVE_KYBER`, that sets a number of screen columns | Kyber |
| `src/mailslot/limits.py` | the project's own constants `SHA1_NAME_WIDTH`, `FALCON_TRAY_ID` and `ML_DSA_44_FORM` | SHA-1, ML-DSA-44, Falcon |
| `src/mailslot/switches.py` | switch names and labels that contain AES-256 and SLH-DSA | AES-256, SLH-DSA |
| `src/mailslot/desks.py` | an import of the project's own module `md5`, the opening hours of a mail desk | MD5 |
| `src/mailslot/md5.py` | that module, the opening hours of mail desk 5 | MD5 |
| `tests/data/intake.yaml` | test data with `sha1` fields and a `sha1:` prefix | SHA-1 |
| `src/mailslot/slips.py` | a comment that says why an old release padded slips for Triple DES | 3DES |
| `src/mailslot/ideas.py` | a suggestion form whose title is IDEA | IDEA |

`corpus/go/gatehouse`:

| file | what it is | algorithm |
| ---- | ---------- | --------- |
| `cmd/gatehouse/help.go` | the help text of the command, which says that old PIN records hashed with scrypt cannot be imported | scrypt |
| `internal/features/legacy_md5.go` | a file guarded by the build tag `legacy_md5` | MD5 |
| `internal/limits/limits.go` | the project's own constants `SHA1ColumnLen`, `MLDSA65NoticeID` and `FalconGateCount` | SHA-1, ML-DSA-65, Falcon |
| `internal/flags/flags.go` | feature-flag names and labels that contain AES-256 and SLH-DSA | AES-256, SLH-DSA |
| `internal/floor/floor.go` | an import of the project's own package `internal/sha3`, the opening hours of a building | SHA3 |
| `internal/sha3/hours.go` | that package, the opening hours of a building | SHA3 |
| `testdata/import-batch.yaml` | test data with `md5` fields and an `md5:` prefix | MD5 |
| `internal/clock/clock.go` | a comment that says what an old release did with Blowfish | Blowfish |
| `internal/dsa/dsa.go` | a client for a digital signage adapter, called DSA by its vendor | DSA |

`corpus/javascript/turnstile`:

| file | what it is | algorithm |
| ---- | ---------- | --------- |
| `src/usage.js` | the help text of the command, which says that old PINs hashed with bcrypt cannot be imported | bcrypt |
| `src/build-flags.js` | a branch guarded by the environment variable `TURNSTILE_3DES_LANES` | 3DES |
| `src/limits.js` | the project's own names `MD5_COLUMN_LENGTH`, `SLH_DSA_NOTICE_ID` and `falconRefusals` | MD5, SLH-DSA, Falcon |
| `src/labels.js` | switch names and labels that contain Argon2 and XMSS | Argon2, XMSS |
| `src/crowd.js` | an import of the project's own file `sha1.js`, the capacity of a hall | SHA-1 |
| `src/sha1.js` | that file, the capacity of a hall | SHA-1 |
| `testdata/scan-batch.yaml` | test data with `md5` fields and an `md5:` prefix | MD5 |
| `src/clock.js` | a comment that says what an old release did with RC4 | RC4 |
| `src/idea.js` | a suggestion box whose entries are called ideas | IDEA |

`corpus/ruby/badge-press`:

| file | what it is | algorithm |
| ---- | ---------- | --------- |
| `lib/badge_press/usage.rb` | help text that says passwords stored with bcrypt are not accepted | bcrypt |
| `lib/badge_press/features.rb` | a `defined?` guard that names PBKDF2 and sets a number of status lines | PBKDF2 |
| `lib/badge_press/limits.rb` | the project's own constants `MD5_NAME_WIDTH`, `FALCON_ROOM` and `XMSS_BOOTH` | MD5, Falcon, XMSS |
| `lib/badge_press/ribbons.rb` | ribbon names and labels that contain SHA-3 and LMS | SHA3, LMS |
| `lib/badge_press/floor_plan.rb` | a `require_relative` of the project's own file `sha1.rb`, the opening hours of a building | SHA-1 |
| `lib/badge_press/sha1.rb` | that file, the opening hours of a building | SHA-1 |
| `spec/fixtures/attendees.yml` | test data with `photo_md5` fields and an `md5:` prefix | MD5 |
| `lib/badge_press/layout.rb` | a comment that says why an old release cut names short for Blowfish | Blowfish |
| `db/seeds.rb` | a constant `SEED` that holds example database rows | SEED |

`corpus/php/parcel-desk`:

| file | what it is | algorithm |
| ---- | ---------- | --------- |
| `src/Help.php` | the help text of the command, which says that old PINs hashed with scrypt cannot be imported | scrypt |
| `src/Compat.php` | a branch guarded by the constant `PARCEL_DESK_BLOWFISH_LABELS` | Blowfish |
| `src/Limits.php` | the project's own names `SHA1_COLUMN_LENGTH`, `ML_DSA_NOTICE_ID` and `$falconVans` | SHA-1, ML-DSA, Falcon |
| `src/Switches.php` | switch names and labels that contain 3DES and SLH-DSA | 3DES, SLH-DSA |
| `src/Depot.php` | an include of the project's own file `md5.php`, the shelf space of a depot floor | MD5 |
| `src/md5.php` | that file, the shelf space of a depot floor | MD5 |
| `testdata/import-batch.yaml` | test data with `sha1` fields and a `sha1:` prefix | SHA-1 |
| `src/Clock.php` | a comment that says what an old release did with RC4 | RC4 |
| `src/Seed.php` | sample rows for a new database, held in a constant called `SEED` | SEED |

`corpus/zig/flintlog`:

| file | what it is | algorithm |
| ---- | ---------- | --------- |
| `src/help.zig` | the help text of the program, which says that RSA station keys of an old release are not read | RSA |
| `src/features.zig` | a compile-time test for a declaration called `LEGACY_MD5_INDEX` | MD5 |
| `src/limits.zig` | the project's own `pbkdf2_hint_len`, `slh_dsa_page_id` and `xmss_bench_count` | PBKDF2, SLH-DSA, XMSS |
| `src/labels.zig` | switch names and labels that contain RC4 and Falcon-512 | RC4, Falcon-512 |
| `src/mast.zig` | an import of the project's own file `sha1.zig`, the pins of a hardware adapter | SHA-1 |
| `src/sha1.zig` | that file, the pins of a hardware adapter | SHA-1 |
| `testdata/replay.yaml` | test data with `sha1` fields and a `sha1:` prefix | SHA-1 |
| `src/rounding.zig` | a comment that says what an old release did with 3DES | 3DES |
| `src/lms.zig` | a reader for a lightning monitoring sensor, called LMS by its vendor | LMS |

Each of these projects also calls a secure random number generator in the file
that plants a predictable one. The secure call is not a planted asset:

| file | what it is |
| ---- | ---------- |
| `corpus/kotlin/fieldpass/src/main/kotlin/io/proofstein/fieldpass/store/GateCodes.kt` | `newSalt` reads `SecureRandom`; the `kotlin.random.Random` call beside it is planted |
| `corpus/c/meterseal/src/pairing.c` | `ms_pairing_secret` calls `psa_generate_random`; the `rand` call beside it is planted |
| `corpus/c/deskvault/src/pairing.c` | `dv_random` calls `BCryptGenRandom`; the `rand` call beside it is planted |
| `corpus/cpp/courierd/src/driver.cpp` | `new_handheld_token` reads Botan's system generator; the `std::mt19937` call beside it is planted |
| `corpus/csharp/claims-desk/Crypto/Access.cs` | `NewKey` reads `RandomNumberGenerator`; the `System.Random` call beside it is planted |
| `corpus/python/mailslot/src/mailslot/tickets.py` | `editor_session` calls `nacl.utils.random`; the `random` call beside it is planted |
| `corpus/go/gatehouse/internal/passes/code.go` | `NewKioskSecret` reads `crypto/rand`; the `math/rand` call beside it is planted |
| `corpus/javascript/turnstile/src/code.js` | `laneToken` calls `randomBytes`; the `Math.random` call beside it is planted |
| `corpus/ruby/badge-press/lib/badge_press/codes.rb` | `scanner_token` calls `SecureRandom`; the `Random` call beside it is planted |
| `corpus/php/parcel-desk/src/Code.php` | `scannerToken` calls `random_bytes`; the `mt_rand` call beside it is planted |
| `corpus/zig/flintlog/src/access.zig` | `pairingKey` reads the system's secure generator; the `std.Random.Xoshiro256` call beside it is planted |

`corpus/c/deskvault/src/cng_status.c` plants no asset either: `BCrypt` and `BCRYPT_` names of the Windows CNG interface that test a status and release a handle, in a project whose operator password hash is bcrypt.
`deskvault` plants the bcrypt password hash in another file, so a report of bcrypt in
this file is unmatched and not charged.

### Precision

**Component precision** is credited crypto components over reported crypto
components.

**Claim precision** is credited `(component, file)` pairs over distinct
`(component, file, line)` claims. Repeated evidence for one location counts as
one claim. Dependency components are in neither figure.

---

## 5. Schema validity

Every CBOM is validated against the CycloneDX JSON schema for the
`specVersion` it declares (`1.6` or `1.7`), vendored unmodified under
`schemas/` (`bom-1.6.schema.json` with `spdx.schema.json` and
`jsf-0.82.schema.json`, and `schemas/1.7/bom-1.7.schema.json` with
`cryptography-defs.schema.json`, `spdx.schema.json` and
`jsf-0.82.schema.json`). `cryptography-defs.schema.json` is the file of CycloneDX
release 1.7.2, and the run manifest records its source and SHA-256 under
`schemas`. Validity is reported per tool as a pass rate and does not affect
detection.

`samples/invalid/` holds three documents that fail validation: a document
missing `specVersion` with an invalid component type, a non-BOM JSON document,
and a truncated file. `tests/test_schema.py` asserts that they are rejected and
that a valid document is accepted.

---

## 6. Public corpus and holdout

**Public and holdout results are reported separately and never averaged.**

The public corpus is seventeen projects in C, C++, C#, Go, Java, JavaScript,
Kotlin, PHP, Python, Ruby, Rust and Zig. The corpus, its ground truth and its
runs' CBOMs are in the repository.

The holdout is generated from the same templates by `tools/generate-holdout.py
--seed <n>`, with transforms that leave the cryptography unchanged:

* a header block shifts every line number;
* wrapper functions, types and import aliases are renamed;
* files move within their package;
* config keys are reordered and, where declared, an algorithm is swapped for
  another member of its family (`ML-KEM-768` to `ML-KEM-1024`). Where the
  swapped algorithm is the hash a certificate is signed with, the certificate is
  signed again with the new hash.

The holdout ground truth is computed from the transformed templates by the same
annotation parser as the public ground truth. Each holdout run uses a new seed.
The seed, the holdout ground truth and the run's CBOMs are archived privately.
None of them, and no holdout corpus, is committed. The run manifest records the SHA-256 of each
withheld CBOM (`tools/withhold-cboms.py`, which also verifies an archive against
them), and `results.json` names each holdout plant by its id, without file or
line.

---

## 7. Corpus export

`tools/collect-cboms.py` exports each public project with `git archive HEAD`
and runs every generator against that export. Holdout projects are copied
without build artifacts (`.git`, `node_modules`, `target`, `dist`,
`__pycache__`, `.venv`).

The scorer also reads a BF-CBOM artifact bundle (`score.py --bundle`).
`tools/publish-corpus.sh` produces each corpus project as a git repository that
BF-CBOM can clone by `file://` URL.

---

## 8. How a run is collected

1. **Corpus.** The run manifest records the corpus commit and the uncommitted
   paths of the tree. A run with an uncommitted path outside the run
   directories under `runs/` is not published.
2. **Holdout.** A holdout run generates a new holdout with a new seed (§6).
3. **Build.** Both corpora are built in the image of `tools/build.Dockerfile`,
   whose base is pinned by digest and whose JDK is pinned by release and
   SHA-256:
   ```
   docker build -t proofstein-build -f tools/build.Dockerfile tools
   docker run --rm -u "$(id -u):$(id -g)" -v "$PWD":/work -v <build-root>:/build \
       -e HOME=/build/home -e PROOFSTEIN_BUILD_ROOT=/build -w /work \
       proofstein-build tools/build-all.sh [ground-truth-holdout]
   ```
   A project that does not build is withdrawn from the run, and the manifest
   records it.
4. **Generators.** `tools/collect-cboms.py --config <generators.json> --out
   runs/<run-id>` runs each generator over each project. The run's
   `generators.json` and any wrapper scripts it calls (`harness/`) are kept in
   the run directory. The manifest records, per tool, its name and released
   version, the SHA-256 of the binary or package, the image and image digest where one is
   used, and the argument vector; per invocation, the exit status, duration,
   output size and stderr tail; and a digest of each judgement table (§9.1).

   The pqprobe command is `pqprobe static --output cbom scan .` from the project
   root, in release 5.2.6 and later. The runs up to 2026-11-24T1156Z record it
   without `static`: they called the release's separate code analyser,
   `pqprobe-static`, which takes the same arguments and writes the same document.
5. **Scoring.**
   ```
   ./score.py --cboms runs/<run-id>/cboms --manifest runs/<run-id>/manifest.json \
       --out runs/<run-id>/results [--ground-truth ground-truth-holdout]
   ```
6. **Holdout CBOMs.** `tools/withhold-cboms.py --run runs/<run-id> --archive
   <archive-dir>` moves them to the private archive and records their digests
   in the manifest.
7. **Table changes.** The manifest lists under `judgement_table_changes` every
   judgement table whose digest changed since the previous run of the same kind,
   with its entries and digest before and after, and the generators that
   prompted the change, if any did (§9.1, rules 2 and 6).

Run ids are the UTC start time to the minute and the kind:
`<YYYY-MM-DD>T<HHMM>Z-public`, `-holdout`, or the name of a tool scored outside
the main table.

The newest run of the seventeen projects is `runs/2026-12-26T1539Z-public`, with
its holdout in `runs/2026-12-26T1539Z-holdout`.

---

## 9. Maintenance

Proofstein is maintained by Ottenheimer GmbH. Ottenheimer GmbH also makes
`pqprobe`, one of the scored generators.

These apply to every tool:

* **No tool-specific logic.** `tests/test_no_tool_specific_logic.py` parses each
  module on the scoring path and fails if a tool name appears in an identifier
  or a non-docstring string literal.
* **Tool-name invariance.**
  `tests/test_scoring.py::test_tool_name_does_not_affect_score` scores one
  document under several tool names, `pqprobe` among them, and asserts
  that the result is the same.
* **One set of rules.** Every rule in §3 and §4 applies to every tool. The scorer
  has no format handling for any single tool.
* **The judgement tables** and their rules, §9.1.

### 9.1 Governance of the judgement tables

The tables in these three modules encode judgement rather than fact:

| Location | Tables | What they decide |
| -------- | ------ | ---------------- |
| `proofstein/cbom.py` | `OID_ALGORITHMS`, `LOCATION_PROPERTY_NAMES`, `LINE_PROPERTY_NAMES` | which OID means which algorithm, and which `properties[]` entries count as evidence |
| `proofstein/matching.py` | `_TOKEN_ALIASES`, `_FAMILY_MARKERS`, `_WHOLE_TOKEN_ONLY`, `_JOSE_NAMES`, `_HYBRID_GROUPS` | which algorithm spellings mean the same thing, which markers identify a family, which names are matched only as complete tokens, what a JOSE algorithm name means, and which hybrid groups are made of which two halves |
| `score.py` | `KNOWN_UNPLANTED` | which algorithms absent from the ground truth go uncharged in every project |

Each run's manifest records a digest of every table at collection, and each
results page gives the digests of the scorer commit that produced it.

1. **A judgement-table change is its own commit**, separate from any run.
2. **The run manifest names the generator that prompted each table change.** A
   change no generator prompted, such as a plain name equivalence, carries no
   `prompted_by`.
3. **Uniform application.** An entry applies to every tool. No entry can be
   scoped to a tool; `tests/test_no_tool_specific_logic.py` fails if one is.
4. **Every entry is covered by the invariance test.**
   `tests/test_table_governance.py` iterates over the tables, scores a document
   exercising each entry under six tool names, `pqprobe` among them, and
   asserts that the result is the same.
5. **No alias collapses distinct families.**
   `test_no_alias_collapses_distinct_families` fails if one does.
6. **Changes between runs are listed in the run manifest**, under
   `judgement_table_changes` (§8, step 7).

**Co-maintainership of these tables is offered to the SEG group at the
University of Bern**, as maintainers of BF-CBOM and CBOMbench and as a party
with no stake in any scored generator. The offer is specifically scoped to the
three tables above: review rights over the entries that encode judgement, which
is the part of Proofstein a conflicted maintainer could most plausibly bend. A
shared table is the only actual cure for a maintainer's judgement being the
single point of trust; the tests above are what make the sharing enforceable
rather than nominal.
