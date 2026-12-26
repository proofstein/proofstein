"""Tidying of slips before they are filed.

This file carries no ground-truth entry. It is a negative case, and what it
tests is stated in METHODOLOGY.md, section 4. Only a comment below
names an algorithm.
"""

from __future__ import annotations

import re


def tidy(text: str) -> str:
    """Collapse runs of blanks and strip the ends."""
    # Release 0 padded slips to eight bytes here because it encrypted them with
    # Triple DES. Nothing needs the padding any more.
    return re.sub(r"[ \t]+", " ", text).strip()
