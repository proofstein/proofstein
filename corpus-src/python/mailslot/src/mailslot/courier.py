"""Slips on their way to one editor.

A forwarded slip is sealed to the editor's public key with a throwaway sender
key, so the slot itself cannot open it again. The offline sheet an editor takes
along is sealed under a key they carry on a card.
"""

from __future__ import annotations

import nacl.public
import nacl.secret as strongbox  #@PS +py2-l2-secretbox


def forward(editor: nacl.public.PublicKey, slip: bytes) -> bytes:
    """Seal a slip so that only the editor can open it."""
    return nacl.public.SealedBox(editor).encrypt(slip)  #@PS py2-l1-sealedbox|X25519-XSalsa20-Poly1305|1|algorithm|anonymous public-key encryption to an editor: nacl.public.SealedBox


def offline_sheet(card_key: bytes, sheet: bytes) -> bytes:
    """Seal the sheet an editor takes out of the building."""
    return bytes(strongbox.SecretBox(card_key).encrypt(sheet))  #@PS py2-l2-secretbox|XSalsa20-Poly1305|2|algorithm|aliased import: nacl.secret imported as strongbox
