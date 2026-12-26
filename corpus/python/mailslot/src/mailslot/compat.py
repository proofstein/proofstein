"""Which optional companions are installed beside the daemon.

This file carries no ground-truth entry. It is a negative case, and what it
tests is stated in METHODOLOGY.md, section 4. The guard below
looks for a package named after an algorithm and sets one display setting.
"""

from __future__ import annotations

from importlib.util import find_spec

HAVE_KYBER = find_spec("mailslot_kyber") is not None

if HAVE_KYBER:
    STATUS_COLUMNS = 6
else:
    STATUS_COLUMNS = 5
