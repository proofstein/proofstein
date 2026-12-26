"""The suggestion box beside the slot.

This file carries no ground-truth entry. It is a negative case, and what it
tests is stated in METHODOLOGY.md, section 4. IDEA is the form's title,
short for Improvement, Date, Explanation, Author; nothing here encrypts.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class IDEA:
    """One filled-in suggestion form."""

    improvement: str
    date: str
    explanation: str
    author: str = "anonymous"

    def summary(self) -> str:
        """Return the line pinned to the board."""
        return f"{self.date}: {self.improvement} ({self.author})"


def newest(forms: list[IDEA]) -> IDEA:
    """Return the most recent form."""
    return max(forms, key=lambda form: form.date)
