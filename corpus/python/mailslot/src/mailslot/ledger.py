"""Names and checksums for the intake ledger.

The entry hash is imported under a local name so the ledger code reads the same
way it did when entries were numbered by hand.
"""

from __future__ import annotations

import nacl.hash
from nacl.encoding import HexEncoder
from nacl.hash import sha256 as entry_name


def name_of(slip: bytes) -> str:
    """Return the ledger name of a slip."""
    return entry_name(slip).decode()


def page_checksum(page: bytes) -> str:
    """Return the checksum printed at the foot of a ledger page."""
    return nacl.hash.sha512(page, encoder=HexEncoder).decode()


def shelf_mark(slip: bytes, desk: bytes) -> str:
    """Return the short mark that files a slip under one desk."""
    return nacl.hash.blake2b(slip, digest_size=16, person=desk[:16]).decode()
