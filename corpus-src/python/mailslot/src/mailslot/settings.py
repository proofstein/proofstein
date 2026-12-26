"""Runtime settings, read from config/mailslot.yaml."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    """The subset of the config file the daemon actually uses."""

    slot: str
    store: str
    slip_cipher: str
    receipt_signature: str
    key_file: str

    @classmethod
    def load(cls, path: str | Path) -> "Settings":
        values = _read_flat_yaml(Path(path))
        return cls(
            slot=values.get("slot.name", ""),
            store=values.get("trays.store", "sealed-memory"),
            slip_cipher=values.get("crypto.slip_cipher", ""),
            receipt_signature=values.get("crypto.receipt_signature", ""),
            key_file=values.get("crypto.key_file", ""),
        )


def _read_flat_yaml(path: Path) -> dict[str, str]:
    """Read the flat ``section.key`` subset of YAML the daemon needs."""
    values: dict[str, str] = {}
    section = ""
    for raw in path.read_text(encoding="utf-8").splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        key, sep, value = stripped.partition(":")
        if not sep:
            continue
        value = value.strip().strip("\"'")
        if not value:
            section = key
            continue
        values[f"{section}.{key}"] = value
    return values
