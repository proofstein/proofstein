"""Sealing for slips at rest.

A slip is sealed the moment it arrives, under the key of the tray it lands in.
"""

from __future__ import annotations

import nacl.secret


def seal(tray_key: bytes, slip: bytes, label: bytes) -> bytes:
    """Seal a slip. The label is authenticated but stays readable."""
    aead = nacl.secret.Aead(tray_key)  #@PS py2-l1-xchacha|XChaCha20-Poly1305|1|algorithm|slip AEAD: nacl.secret.Aead is XChaCha20-Poly1305
    return bytes(aead.encrypt(slip, label))


def open_slip(tray_key: bytes, sealed: bytes, label: bytes) -> bytes:
    """Reverse :func:`seal`."""
    return nacl.secret.Aead(tray_key).decrypt(sealed, label)
