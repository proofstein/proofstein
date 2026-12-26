"""Answers questions about the mail desks.

This file carries no ground-truth entry. It is a negative case, and what it
tests is stated in METHODOLOGY.md, section 4. The import below is this
project's own module of opening hours.
"""

from __future__ import annotations

from . import md5


def is_open(hour: int) -> bool:
    """Report whether the desk is staffed at an hour of the day."""
    return md5.OPENS <= hour < md5.CLOSES
