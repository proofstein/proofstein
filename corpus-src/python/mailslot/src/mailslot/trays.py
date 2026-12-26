"""Trays that hold sealed slips.

Trays are looked up by the name in the config file rather than constructed
directly, so that adding one does not mean touching the daemon.
"""

from __future__ import annotations

from collections.abc import Callable

from . import envelope


class SealedTray:
    """An in-memory tray that seals every slip before it is kept."""

    def __init__(self, tray_key: bytes) -> None:
        self._tray_key = tray_key
        self._slips: dict[str, bytes] = {}

    def drop(self, name: str, slip: bytes) -> int:
        sealed = envelope.seal(self._tray_key, slip, name.encode())  #@PS py2-l3-wrapper|XChaCha20-Poly1305|3|algorithm|AEAD reached only through the tray table; the helper is in envelope.py
        self._slips[name] = sealed
        return len(sealed)

    def take(self, name: str) -> bytes:
        return envelope.open_slip(self._tray_key, self._slips.pop(name), name.encode())


#: Tray names as they appear in config/mailslot.yaml.
TRAYS: dict[str, Callable[[bytes], SealedTray]] = {
    "sealed-memory": SealedTray,
    "sealed-spool": SealedTray,
}


def open_tray(name: str, tray_key: bytes) -> SealedTray:
    """Resolve a tray by config name."""
    try:
        factory = TRAYS[name]
    except KeyError:
        raise ValueError(f"trays: unknown tray {name!r}") from None
    return factory(tray_key)  #@PS +py2-l3-wrapper
