# 2026-12-26T1539Z, holdout

|  |  |
|---|---|
| date | 2026-12-26T15:39:16Z |
| corpus commit | `681118c`, holdout variants generated from it with an unpublished seed |
| assets | 393 |

## How each tool was run

The generators ran over the holdout variants of the seventeen projects, with the definitions of `runs/2026-12-26T1539Z-public/generators.json`.

Both corpora were built with `tools/build-all.sh` in the image of `tools/build.Dockerfile` (image id `sha256:eeb368d3c59443c3d820a0cbcf268eb2a8d65742c2913b942bc8095b3cb7ce5e`), 17 of 17 projects each. The generators other than cdxgen ran in that image through `harness/in-image.sh`, which mounts the project, this repository and the tool binaries read-only. cdxgen ran from its own images through `tools/cdxgen-docker.sh`.

**cdxgen 12.8.2** writes CycloneDX itself: `tools/cdxgen-docker.sh --json-pretty --include-crypto -o <output> <project>`, in `ghcr.io/cyclonedx/cdxgen@sha256:d2a9f784c6d3d71a9d143dd69e6ca43fdb340282b1e43d1b99ad07e9321a4783`. It records source files in `properties[].SrcFile`, without line numbers.

**cdxgen 13.8.0** writes CycloneDX itself, with the arguments of cdxgen 12.8.2 and `--spec-version=1.6`, in `ghcr.io/cdxgen/cdxgen@sha256:2bbfeffaa64801cac126e60441acaf8ceedd8eb939b32c3dad15519dce3ef5c6`, through `harness/cdxgen-own-dir.sh`, which gives each project its own output directory.

**pqprobe 5.4.4** writes CycloneDX itself: `pqprobe static --output cbom scan .` from the project root, exit 1 accepted.

**cryptoscan 1.5.0** (release tarball, checksum verified) writes CycloneDX itself: `cryptoscan scan . --format cbom --no-color`, exit 1 accepted, and again with `--include-quantum-safe`. By default it omits the findings it classes as quantum-safe, AES and the SHA-2 family among them.

**cbomkit-theia 1.1.2** (built in the build image) writes CycloneDX itself: `cbomkit-theia dir .`. It reads certificates, keys, `java.security` and OpenSSL configuration, and no source code.

**Opengrep 2.0.0** (`opengrep_linux_x86`, cosign signature verified) has no CycloneDX output. `harness/opengrep-cbom.sh` runs it with the 115 rules of the archived opengrep-rules set whose metadata names a cryptographic CWE (`harness/select_rules.py`), rule set digest `24c584c1244f8dc0` (`harness/ruleset-digest.sh`), and writes one component per result, named after its rule, at the reported file and line. The rules are not committed here.

**CodeQL 2.27.5** (bundle, checksum verified) has no CycloneDX output. `harness/codeql-cbom.sh` builds a database with `--build-mode=none` for each language of a project that has an inventory query, and writes one component per result, named after its algorithm, at its location. The queries are `experimental/cryptography/inventory/new_models/AllCryptoAlgorithms.ql` for C/C++ and Python, and every `experimental/quantum/InventorySlices/Known*Algorithm.ql` for Java. `lanyard`, `loss-office`, `crewbadge`, `galepost`, `wicket`, `coat-check`, `vaultcrate`, `ticket-gateway` and `boarding-gate` contain none of these languages and have no document.

## Scores

| tool | scored assets | detection rate | claim precision | false positives |
|---|---|---|---|---|
| cdxgen 12.8.2 | 393 | 3% (13/393) | 13% (8/61) | 2 |
| cdxgen 13.8.0 | 393 | 8% (32/393) | 34% (27/79) | 0 |
| pqprobe 5.4.4 | 393 | 100% (393/393) | 59% (449/765) | 0 |
| cryptoscan 1.5.0, `--include-quantum-safe` | 393 | 50% (196/393) | 38% (198/527) | 48 |
| cryptoscan 1.5.0 | 393 | 38% (149/393) | 34% (153/454) | 46 |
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

cdxgen 12.8.2: two phantom algorithms.

cryptoscan 1.5.0, `--include-quantum-safe`: 48 phantom algorithms.

cryptoscan 1.5.0: 46 phantom algorithms.

CodeQL 2.27.5: one phantom algorithm.

127 of 127 documents were schema-valid. No document pointed at a file outside its project.
