"""Editor passphrases."""

from __future__ import annotations

from nacl import pwhash


def enrol(passphrase: str) -> bytes:
    """Return the stored record for a passphrase."""
    return pwhash.argon2id.str(passphrase.encode())


def check(record: bytes, passphrase: str) -> bool:
    """Report whether a passphrase matches its record. Raises on a mismatch."""
    return pwhash.verify(record, passphrase.encode())
