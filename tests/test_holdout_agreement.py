# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Ottenheimer GmbH
"""A generated holdout's answer key must state what its code states.

For every plant, the algorithm and parameter set are read from the generated
code and compared with the answer key. The code is read at the planted line and
the accepted locations. Where those do not state everything, ``STATED_AT`` names
the line of the project that does. Key and certificate files are read from their
DER: each must hold exactly the algorithm its answer states, be listed in the
answer key, and, for a certificate, be signed with a hash the key states. A plant whose code cannot be read fails, so a new plant needs either a line
that states its algorithm or an entry in ``STATED_AT``.
"""

from __future__ import annotations

import base64
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
GENERATOR = REPO_ROOT / "tools" / "generate-holdout.py"
SEEDS = (1, 2, 3, 4, 5)

sys.path.insert(0, str(REPO_ROOT / "tools"))

import certsign  # noqa: E402

#: What a spelling states, as (pattern, name). ``\\1`` in a name is the parameter.
SPELLINGS = [
    (re.compile(pattern, re.IGNORECASE), name)
    for pattern, name in (
        (r"(?:ML[-_]?KEM|MLKEM_PARAMETER_SET|(?:De|En)capsulationKey|mlkem\.GenerateKey)[-_]?(512|768|1024)", r"ML-KEM-\1"),
        (r"ML[-_]?KEM", "ML-KEM"),
        (r"ML[-_]?DSA[-_]?(44|65|87)", r"ML-DSA-\1"),
        (r"ML_DSA_(4|6|8)x(4|5|7)", r"ML-DSA-\1\2"),
        (r"ML[-_]?DSA", "ML-DSA"),
        (r"SLH[-_]?DSA", "SLH-DSA"),
        (r"falcon[-_]?(512|1024)", r"Falcon-\1"),
        (r"XMSS", "XMSS"),
        (r"(?<![a-z])LMS", "LMS"),
        (r"(?<!RS)AES(?:GCM|[-_/])?(128|192|256)", r"AES-\1"),
        (r"AES-GCM', length: (128|192|256)", r"AES-\1"),
        (r"(?<!RS)AES", "AES"),
        (r"GCM", "GCM"),
        (r"CCM", "CCM"),
        (r"CMAC", "CMAC"),
        (r"CBC", "CBC"),
        (r"xchacha20", "XChaCha20"),
        (r"(?<!x)chacha20", "ChaCha20"),
        (r"chacha20poly1305\.NewX|nacl\.secret\.Aead", "XChaCha20"),
        (r"xsalsa20|secretbox|SealedBox", "XSalsa20"),
        (r"SHA[-_]?(256|384|512)(?![-_]?[0-9])", r"SHA-\1"),
        (r"RSA[^;]*?(?<![0-9])(2048|3072|4096)(?![0-9])", r"RSA-\1"),
        (r"RSA|RS256|PS256", "RSA"),
        (r"PSS|PS256", "PSS"),
        (r"OAEP", "OAEP"),
        (r"ECDSA|ES256", "ECDSA"),
        (r"ECDH(?!E)|ECDiffieHellman|(?:x|curve)25519|nacl\.public\.", "ECDH"),
        (r"(?:ecdsa|(?<![a-z0-9]))P[-_]?(256|384|521)(?!K)|nistP(256|384|521)|secp(256|384|521)r1|ES(256)|prime(256)v1", r"P-\1\2\3\4\5"),
        (r"SECP_R1\), (256|384|521)", r"P-\1"),
        (r"ed25519|nacl(?:\.signing\.|::)SigningKey|sodium_crypto_sign_", "Ed25519"),
        (r"(?:x|curve)25519|nacl\.public\.", "X25519"),
        (r"argon2id|argon2\.IDKey|sodium_crypto_pwhash_str", "Argon2id"),
        (r"scrypt", "scrypt"),
        (r"(?<![a-z_])bcrypt(?![a-z_])|crypt_gensalt_rn\(\"\$2b\$", "bcrypt"),
        (r"pbkdf2", "PBKDF2"),
        (r"HMAC", "HMAC"),
        (r"HKDF", "HKDF"),
        (r"blake2b", "BLAKE2b (BLAKE2)"),
        (r"ffdhe(\d+)", r"ffdhe\1"),
        (r"TLSv?1[._](2|3)", r"TLSv1.\1"),
        (r"\bDHE", "DHE"),
        (r"ECDHE", "ECDHE"),
    )
]

#: Lines that complete what a plant's own line states, as (pattern, form). The
#: form is "line", to read the matching line, or the text its number states.
STATED_AT: dict[str, tuple[tuple[str, str], ...]] = {
    "go-l1-aes-block": ((r"if len\(key\) != (\d+)", "AES-{bits}"),),
    "go-l1-aes-gcm": ((r"if len\(key\) != (\d+)", "AES-{bits}"), (r"aes\.NewCipher\(", "line")),
    "java-l1-aesgcm": ((r"int DATA_KEY_BYTES = (\d+);", "AES-{bits}"),),
    "java-l1-ecdsa": ((r"peers\.initialize\(", "line"),),
    "java-l1-rsa": ((r"int SETTLEMENT_KEY_BITS = (\d+);", "RSA-{n}"),),
    "py-l1-aesgcm": ((r"^DATA_KEY_BYTES = (\d+)", "AES-{bits}"),),
    "py-l1-rsa": ((r"^AUDIT_KEY_BITS = (\d+)", "RSA-{n}"),),
    "rust-l1-ecdsa": ((r"as EcdsaSigningKey;", "line"),),
    "rust-l1-rsa": ((r"const ARCHIVE_KEY_BITS: usize = (\d+);", "RSA-{n}"),),
    "c2-l1-aesccm": (
        (r"#define MS_KEY_BYTES (\d+)", "AES-{bits}"),
        (r"psa_set_key_type\(&attributes, PSA_KEY_TYPE_AES\)", "line"),
    ),
    "c2-l1-cmac": ((r"mbedtls_cipher_cmac\(info,", "line"),),
    "c3-l1-aesgcm": (
        (r"#define DV_KEY_BYTES (\d+)", "AES-{bits}"),
        (r"BCryptSetProperty\(provider, BCRYPT_CHAINING_MODE", "line"),
    ),
    "c3-l1-bcrypt": ((r"crypt_gensalt_rn\(", "line"),),
    "c3-l1-capi-aes": ((r"DWORD mode = CRYPT_MODE_", "line"),),
    "c3-l1-mldsa": ((r"BCryptSetProperty\(\*out, BCRYPT_PARAMETER_SET_NAME, .*MLDSA_PARAMETER_SET_(\d+)", "ML-DSA-{n}"),),
    "c3-l1-mlkem": ((r"BCryptSetProperty\(pair, BCRYPT_PARAMETER_SET_NAME", "line"),),
    "c3-l1-rsa": ((r"DWORD bits = (\d+);", "RSA-{n}"),),
    "cs-l1-aesgcm": ((r"byte\[\] \w+\(\) => RandomNumberGenerator\.GetBytes\((\d+)\)", "AES-{bits}"),),
    "kt-l1-aesgcm": ((r"const val KEY_BYTES = (\d+)", "AES-{bits}"),),
    "kt-l1-keystore-aes": ((r"\.setKeySize\((\d+)\)", "AES-{n}"), (r"\.setBlockModes\(", "line")),
    "kt-l1-rsa": ((r"const val KEY_BITS = (\d+)", "RSA-{n}"),),
}

#: Plants that reach their algorithm through another plant's code.
REACHES: dict[str, str] = {
    "c-l3-wrapper": "c-l1-aesgcm",
    "c2-l3-wrapper": "c2-l1-aesccm",
    "c3-l3-wrapper": "c3-l1-aesgcm",
    "cpp-l3-wrapper": "cpp-l1-aesgcm",
    "cs-l3-wrapper": "cs-l1-aesgcm",
    "go-l3-wrapper": "go-l1-aes-gcm",
    "go2-l3-pin": "go2-l1-argon2",
    "go2-l3-sheet": "go2-l1-ed25519",
    "go2-l3-store": "go2-l1-xchacha",
    "java-l1-sha256rsa": "java-l1-rsa",
    "java-l3-wrapper": "java-l1-aesgcm",
    "java-l4-prop-settlement": "java-l1-rsa",
    "js-l3-wrapper": "js-l1-aesgcm",
    "js2-l3-wrapper": "js2-l1-aesgcm",
    "kt-l3-wrapper": "kt-l1-aesgcm",
    "php-l3-wrapper": "php-l1-aesgcm",
    "py-l3-wrapper": "py-l1-aesgcm",
    "py2-l3-wrapper": "py2-l1-xchacha",
    "rb-l3-wrapper": "rb-l1-aesgcm",
    "rust-l3-wrapper": "rust-l1-aesgcm",
    "zig-l3-wrapper": "zig-l1-aesgcm",
}

#: DER encodings that identify a key: object identifiers, and the header of an
#: RSA modulus of each size.
DER = (
    (bytes.fromhex("2b6570"), "Ed25519"),
    (bytes.fromhex("2a8648ce3d030107"), "ECDSA-P256"),
    (bytes.fromhex("2b81040022"), "ECDSA-P384"),
    (bytes.fromhex("608648016503040312"), "ML-DSA-65"),
    (bytes.fromhex("0282010100"), "RSA-2048"),
    (bytes.fromhex("0282018100"), "RSA-3072"),
    (bytes.fromhex("2a864886f70d010701"), "PKCS#12"),
)


KEY_FILE_SUFFIXES = frozenset({".pem", ".p12", ".jks", ".der", ".crt", ".key"})

#: Directories a local build leaves in a project.
IGNORED = frozenset({"node_modules", "target", "dist", ".venv", "vendor", "build"})


def read(text: str) -> set[str]:
    """Every algorithm and parameter set a piece of text states."""
    return {match.expand(name) for pattern, name in SPELLINGS for match in pattern.finditer(text)}


def key_file_der(path: Path) -> bytes:
    blob = path.read_bytes()
    if b"-----BEGIN" in blob[:400]:
        blob = base64.b64decode(b"".join(l for l in blob.splitlines() if b"-----" not in l))
    return blob


def read_key_file(path: Path) -> set[str]:
    blob = key_file_der(path)
    return {name for marker, name in DER if marker in blob}


def certificate_disagreement(root: Path, asset: dict, assets: dict[str, dict]) -> str | None:
    """Why a certificate's signature disagrees with the answer key, or None."""
    certificate = key_file_der(root / asset["file"])
    signed_with = certsign.signature_hash(certificate)
    if signed_with is None:
        return f"{asset['id']}: cannot read the hash the certificate is signed with"
    if not any(signed_with in read(other["algorithm"]) for other in assets.values()):
        return f"{asset['id']}: certificate is signed with {signed_with}, which the key states nowhere"
    if asset["algorithm"] == "ECDSA-P256" and not certsign.is_self_signed_by_its_key(certificate):
        return f"{asset['id']}: the certificate's signature does not verify"
    return None


def project_lines(root: Path) -> list[str]:
    lines: list[str] = []
    for path in sorted(root.rglob("*")):
        if path.is_file():
            try:
                lines.extend(path.read_text(encoding="utf-8").splitlines())
            except UnicodeDecodeError:
                continue
    return lines


def code_states(root: Path, asset: dict, assets: dict[str, dict], lines: list[str]) -> set[str]:
    """What the generated code states about one plant."""
    if asset["layer"] == 6:
        return read_key_file(root / asset["file"])

    stated: set[str] = set()
    for place in [asset, *asset.get("accept_locations", [])]:
        text = (root / place["file"]).read_text(encoding="utf-8").splitlines()[place["line"] - 1]
        stated |= read(text) | {word.lower() for word in re.findall(r"[A-Za-z][\w.]*|\d+", text)}
    for pattern, form in STATED_AT.get(asset["id"], ()):
        for line in lines:
            match = re.search(pattern, line)
            if match and form == "line":
                stated |= read(line)
            elif match:
                number = int(match.group(1)) if match.groups() else 0
                stated |= read(form.format(n=number, bits=number * 8))
    if asset["id"] in REACHES:
        stated |= code_states(root, assets[REACHES[asset["id"]]], assets, lines)
    if any(name.startswith("P-") for name in stated) and "ECDH" not in stated:
        stated.add("ECDSA")  # an elliptic-curve key pair with no other stated use
    return stated


def disagreement(root: Path, asset: dict, assets: dict[str, dict], lines: list[str]) -> str | None:
    """Why the key and the code of one plant disagree, or None."""
    key = asset["algorithm"]
    stated = code_states(root, asset, assets, lines)
    if asset["layer"] == 6:
        # The file holds this algorithm and no other.
        missing = {key} ^ stated
        if not missing and asset["cyclonedx_asset_type"] == "certificate":
            return certificate_disagreement(root, asset, assets)
    elif read(key):
        missing = read(key) - stated
    else:
        # A package or a generator is named by its own name.
        words = set(re.findall(r"[a-z0-9]+", key.lower())) - {"prng", "com", "org", "github", "golang"}
        found = {part for name in stated for part in re.findall(r"[a-z0-9]+", name.lower())}
        missing = set() if words & found else {key}
    if not missing:
        return None
    where = "file and key differ in" if asset["layer"] == 6 else "code does not state"
    return f"{asset['id']}: key says {key}, {where} {sorted(missing)}"


def disagreements(document: dict, root: Path) -> list[str]:
    lines = project_lines(root)
    assets = {asset["id"]: asset for asset in document["assets"]}
    found = [why for asset in document["assets"] if (why := disagreement(root, asset, assets, lines))]
    listed = {asset["file"] for asset in document["assets"] if asset["layer"] == 6}
    for path in sorted(root.rglob("*")):
        name = path.relative_to(root).as_posix()
        if path.suffix in KEY_FILE_SUFFIXES and not IGNORED & set(path.parts) and name not in listed:
            found.append(f"{name}: key or certificate file without an answer")
    return found


#: One other member of each family, to check that the reader tells them apart.
OTHER = (
    ("ML-KEM-768", "ML-KEM-1024"), ("ML-KEM-1024", "ML-KEM-768"), ("ML-KEM-512", "ML-KEM-768"),
    ("MLKEM768", "MLKEM1024"), ("ML-DSA-65", "ML-DSA-87"), ("AES-256", "AES-128"), ("AES-128", "AES-256"),
    ("SHA-256", "SHA-512"), ("SHA-512", "SHA-256"), ("RSA-2048", "RSA-4096"), ("RSA-3072", "RSA-4096"),
    ("P256", "P521"), ("P384", "P521"), ("Falcon-512", "Falcon-1024"), ("Falcon-1024", "Falcon-512"),
)


class TestHoldoutKeyAgreesWithCode(unittest.TestCase):
    def test_every_plant_of_every_generated_holdout(self):
        with tempfile.TemporaryDirectory() as temporary:
            for seed in SEEDS:
                out, keys = Path(temporary) / f"{seed}", Path(temporary) / f"{seed}-keys"
                subprocess.run(
                    [sys.executable, str(GENERATOR), "--seed", str(seed), "--quiet"]
                    + ["--out", str(out), "--ground-truth-out", str(keys)],
                    check=True,
                    timeout=180,
                )
                documents = [json.loads(path.read_text(encoding="utf-8")) for path in sorted(keys.glob("*.json"))]
                self.assertEqual(len(documents), len(list((REPO_ROOT / "ground-truth").glob("*.json"))))
                for document in documents:
                    public = json.loads((REPO_ROOT / "ground-truth" / f"{document['derived_from']}.json").read_text(encoding="utf-8"))
                    with self.subTest(seed=seed, project=document["derived_from"]):
                        self.assertEqual({a["id"] for a in document["assets"]}, {a["id"] for a in public["assets"]})
                        root = out / document["language"] / document["project"]
                        self.assertEqual(disagreements(document, root), [])


class TestReader(unittest.TestCase):
    """The public corpus agrees with itself, and a wrong parameter set is seen."""

    def test_public_corpus_and_a_wrong_key(self):
        for path in sorted((REPO_ROOT / "ground-truth").glob("*.json")):
            document = json.loads(path.read_text(encoding="utf-8"))
            root = REPO_ROOT / document["corpus_path"]
            lines = project_lines(root)
            assets = {asset["id"]: asset for asset in document["assets"]}
            for asset in document["assets"]:
                with self.subTest(asset=asset["id"]):
                    self.assertIsNone(disagreement(root, asset, assets, lines))
                    for name, other in OTHER:
                        if name in asset["algorithm"] and asset["layer"] != 5:
                            wrong = {**asset, "algorithm": asset["algorithm"].replace(name, other)}
                            self.assertIsNotNone(disagreement(root, wrong, assets, lines), wrong["algorithm"])

    def test_a_certificate_signed_with_a_hash_the_key_lacks(self):
        document = json.loads((REPO_ROOT / "ground-truth" / "mailslot.json").read_text(encoding="utf-8"))
        root = REPO_ROOT / document["corpus_path"]
        for asset in document["assets"]:
            asset["algorithm"] = asset["algorithm"].replace("SHA-256", "SHA-512")
        assets = {asset["id"]: asset for asset in document["assets"]}
        why = disagreement(root, assets["py2-l6-intake-cert"], assets, [])
        self.assertIn("signed with SHA-256", why or "")


class TestCertificateSigning(unittest.TestCase):
    def test_rfc_6979_vector(self):
        secret = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
        r, s = certsign.sign(secret, b"sample", "SHA-512")
        self.assertEqual(r, 0x8496A60B5E9B47C825488827E0495B0E3FA109EC4568FD3F8D1097678EB97F00)
        self.assertEqual(s, 0x2362AB1ADBE2B8ADF9CB9EDAB740EA6049C028114F2460F96554F61FAE3302FE)


if __name__ == "__main__":
    unittest.main()
