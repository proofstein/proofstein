"""Fixed sizes and numbers of the intake ledger.

This file carries no ground-truth entry. It is a negative case, and what it
tests is stated in METHODOLOGY.md, section 4. Every value here
is the project's own number; none of them configures cryptography.
"""

from __future__ import annotations

#: Width of the old_name column. Ledgers from release 0 filled it.
SHA1_NAME_WIDTH = 40

#: The tray in the Falcon Lane office.
FALCON_TRAY_ID = 12

#: The form a source fills in to ask for the ML-DSA receipt trial.
ML_DSA_44_FORM = 244


def fits_old_column(name: str) -> bool:
    """Report whether a name still fits the old column."""
    return len(name) <= SHA1_NAME_WIDTH


def form_for(tray: int) -> int:
    """Return the form handed out at a tray."""
    return ML_DSA_44_FORM if tray == FALCON_TRAY_ID else 0
