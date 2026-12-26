"""Names and checksums for the intake ledger.

The entry hash is imported under a local name so the ledger code reads the same
way it did when entries were numbered by hand.
"""

from __future__ import annotations

import nacl.hash
from nacl.encoding import HexEncoder
from nacl.hash import sha256 as entry_name  #@PS +py2-l2-entryhash


def name_of(slip: bytes) -> str:
    """Return the ledger name of a slip."""
    return entry_name(slip).decode()  #@PS py2-l2-entryhash|SHA-256|2|algorithm|aliased import: nacl.hash.sha256 imported as entry_name


def page_checksum(page: bytes) -> str:
    """Return the checksum printed at the foot of a ledger page."""
    return nacl.hash.sha512(page, encoder=HexEncoder).decode()  #@PS py2-l1-sha512|SHA-512|1|algorithm|ledger page checksum


def shelf_mark(slip: bytes, desk: bytes) -> str:
    """Return the short mark that files a slip under one desk."""
    return nacl.hash.blake2b(slip, digest_size=16, person=desk[:16]).decode()  #@PS py2-l1-blake2b|BLAKE2b (BLAKE2)|1|algorithm|shelf mark, personalised per desk
