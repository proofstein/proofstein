"""Claim tickets for sources and session tokens for editors."""

from __future__ import annotations

import random

import nacl.utils

TICKET_LETTERS = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def claim_ticket() -> str:
    """Return the ticket a source shows to read the reply to a slip."""
    return "".join(random.choice(TICKET_LETTERS) for _ in range(10))


def editor_session() -> bytes:
    """Return the token of one editor session."""
    return nacl.utils.random(32)
