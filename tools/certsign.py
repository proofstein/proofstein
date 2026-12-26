#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Ottenheimer GmbH
"""Sign a corpus certificate again with another hash.

A holdout that swaps the hash of a project swaps it in the project's
certificates too. The certificate keeps its names, dates, serial number and key;
its signature algorithm and signature change. Signatures are deterministic
(RFC 6979), so one seed always yields the same bytes.

Covers ECDSA on P-256, for the throwaway test keys of the corpus only: the
arithmetic is not constant-time.
"""

from __future__ import annotations

import base64
import hashlib
import hmac

P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)

#: Object identifiers of the certificate signature algorithms, by hash.
ECDSA_WITH = {
    "SHA-256": bytes.fromhex("06082a8648ce3d040302"),
    "SHA-384": bytes.fromhex("06082a8648ce3d040303"),
    "SHA-512": bytes.fromhex("06082a8648ce3d040304"),
}
RSA_WITH = {
    "SHA-256": bytes.fromhex("06092a864886f70d01010b"),
    "SHA-384": bytes.fromhex("06092a864886f70d01010c"),
    "SHA-512": bytes.fromhex("06092a864886f70d01010d"),
}
HASHES = {"SHA-256": hashlib.sha256, "SHA-384": hashlib.sha384, "SHA-512": hashlib.sha512}

#: The start of a P-256 subject public key: id-ecPublicKey, prime256v1, and an
#: uncompressed point.
P256_POINT = bytes.fromhex("06072a8648ce3d020106082a8648ce3d030107034200" + "04")
#: The start of a 32-byte ECPrivateKey: version 1 and the octet string.
P256_SCALAR = bytes.fromhex("0201010420")


def _add(a, b):
    if a is None or b is None:
        return a or b
    if a[0] == b[0]:
        if (a[1] + b[1]) % P == 0:
            return None
        slope = (3 * a[0] * a[0] - 3) * pow(2 * a[1], -1, P)
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, P)
    x = (slope * slope - a[0] - b[0]) % P
    return x, (slope * (a[0] - x) - a[1]) % P


def _multiply(k, point):
    result = None
    while k:
        if k & 1:
            result = _add(result, point)
        point = _add(point, point)
        k >>= 1
    return result


def _nonces(secret: int, digest: bytes, hash_):
    """Candidate nonces of RFC 6979, section 3.2."""
    seed = secret.to_bytes(32, "big") + (_integer(digest) % N).to_bytes(32, "big")
    size = hash_().digest_size
    key, value = b"\x00" * size, b"\x01" * size
    for separator in (b"\x00", b"\x01"):
        key = hmac.new(key, value + separator + seed, hash_).digest()
        value = hmac.new(key, value, hash_).digest()
    while True:
        value = hmac.new(key, value, hash_).digest()
        yield int.from_bytes(value[:32], "big")
        key = hmac.new(key, value + b"\x00", hash_).digest()
        value = hmac.new(key, value, hash_).digest()


def _integer(digest: bytes) -> int:
    return int.from_bytes(digest[:32], "big")


def sign(secret: int, message: bytes, hash_name: str) -> tuple[int, int]:
    hash_ = HASHES[hash_name]
    digest = hash_(message).digest()
    for k in _nonces(secret, digest, hash_):
        if not 0 < k < N:
            continue
        r = _multiply(k, G)[0] % N
        s = pow(k, -1, N) * (_integer(digest) + r * secret) % N
        if r and s:
            return r, s
    raise AssertionError("unreachable")


def verify(point: tuple[int, int], message: bytes, signature: tuple[int, int], hash_name: str) -> bool:
    r, s = signature
    if not (0 < r < N and 0 < s < N):
        return False
    w = pow(s, -1, N)
    e = _integer(HASHES[hash_name](message).digest())
    total = _add(_multiply(e * w % N, G), _multiply(r * w % N, point))
    return total is not None and total[0] % N == r


def _tlv(blob: bytes, at: int = 0) -> tuple[int, int, int]:
    """The tag of the DER element at an offset, and where its content starts and ends."""
    length, start = blob[at + 1], at + 2
    if length & 0x80:
        count = length & 0x7F
        length, start = int.from_bytes(blob[start : start + count], "big"), start + count
    return blob[at], start, start + length


def _der(tag: int, content: bytes) -> bytes:
    size = len(content)
    if size < 0x80:
        return bytes([tag, size]) + content
    length = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(length)]) + length + content


def _der_integer(value: int) -> bytes:
    return _der(0x02, value.to_bytes(value.bit_length() // 8 + 1, "big"))


def from_pem(text: str) -> bytes:
    return base64.b64decode("".join(line for line in text.splitlines() if "-----" not in line))


def _split(certificate: bytes) -> tuple[bytes, bytes, bytes]:
    """The signed part, the signature algorithm and the signature, each whole."""
    parts, at = [], _tlv(certificate)[1]
    for _ in range(3):
        end = _tlv(certificate, at)[2]
        parts.append(certificate[at:end])
        at = end
    return parts[0], parts[1], parts[2]


def signature_hash(certificate: bytes) -> str | None:
    """The hash a certificate is signed with, or None if it is not one listed here."""
    algorithm = _split(certificate)[1]
    for table in (ECDSA_WITH, RSA_WITH):
        for name, identifier in table.items():
            if identifier in algorithm:
                return name
    return None


def _point(signed: bytes) -> tuple[int, int] | None:
    at = signed.find(P256_POINT)
    if at < 0:
        return None
    at += len(P256_POINT)
    return int.from_bytes(signed[at : at + 32], "big"), int.from_bytes(signed[at + 32 : at + 64], "big")


def is_self_signed_by_its_key(certificate: bytes) -> bool:
    """Whether a P-256 certificate's signature verifies under its own key."""
    signed, _, bits = _split(certificate)
    signature = bits[_tlv(bits)[1] + 1 :]
    at, numbers = _tlv(signature)[1], []
    for _ in range(2):
        _, start, end = _tlv(signature, at)
        numbers.append(int.from_bytes(signature[start:end], "big"))
        at = end
    return verify(_point(signed), signed, (numbers[0], numbers[1]), signature_hash(certificate))


def resign(certificate_pem: str, key_pems: list[str], old: str, new: str) -> str:
    """Sign a self-signed P-256 certificate again with the hash ``new``."""
    signed, algorithm, _ = _split(from_pem(certificate_pem))
    if ECDSA_WITH[old] not in algorithm or signed.count(ECDSA_WITH[old]) != 1:
        raise ValueError("only a certificate signed with ECDSA can be signed again")
    point = _point(signed)
    for pem in key_pems:
        key = from_pem(pem)
        at = key.find(P256_SCALAR)
        if at < 0:
            continue
        secret = int.from_bytes(key[at + len(P256_SCALAR) :][:32], "big")
        if point is not None and _multiply(secret, G) == point:
            break
    else:
        raise ValueError("no P-256 key in the project belongs to the certificate")

    signed = signed.replace(ECDSA_WITH[old], ECDSA_WITH[new])
    algorithm = algorithm.replace(ECDSA_WITH[old], ECDSA_WITH[new])
    r, s = sign(secret, signed, new)
    signature = _der(0x30, _der_integer(r) + _der_integer(s))
    whole = _der(0x30, signed + algorithm + _der(0x03, b"\x00" + signature))
    body = base64.b64encode(whole).decode()
    lines = [body[i : i + 64] for i in range(0, len(body), 64)]
    return "\n".join(["-----BEGIN CERTIFICATE-----", *lines, "-----END CERTIFICATE-----", ""])
