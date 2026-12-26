"""Notices the daemon shows to whoever runs it.

This file carries no ground-truth entry. It is a negative case, and what it
tests is stated in METHODOLOGY.md, section 4. It holds text
for people to read.
"""

from __future__ import annotations

UPGRADE = (
    "Slots created before 1.4 have an RSA-2048 intake key, which this release does not "
    "read. Empty the trays with the old release first."
)


def moved(slot: str) -> str:
    """Return the line shown when a slot has changed its address."""
    return f"The slot {slot} has moved. Ask the desk for the new address."
