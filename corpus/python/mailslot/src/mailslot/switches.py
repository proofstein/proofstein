"""Switches the editor screen shows.

This file carries no ground-truth entry. It is a negative case, and what it
tests is stated in METHODOLOGY.md, section 4. The names and labels are
for people; turning one on changes no cryptography.
"""

from __future__ import annotations

SWITCHES: dict[str, tuple[str, bool]] = {
    "show-aes-256-seal": ("Show the AES-256 seal on the front page", False),
    "slh-dsa-reading-list": ("Link the SLH-DSA reading list", False),
    "large-type": ("Large type", True),
}


def label(name: str) -> str:
    """Return the label shown beside a switch."""
    return SWITCHES[name][0]


def enabled(name: str) -> bool:
    """Return the default of a switch."""
    return SWITCHES[name][1]
