"""Long-lived key material for one mailslot."""

from __future__ import annotations

from dataclasses import dataclass

import nacl.public
import nacl.signing


@dataclass
class SlotIdentity:
    """The keys a slot needs before it can take slips."""

    receipts: nacl.signing.SigningKey
    intake: nacl.public.PrivateKey

    @classmethod
    def generate(cls) -> "SlotIdentity":
        receipts = nacl.signing.SigningKey.generate()  #@PS py2-l1-ed25519|Ed25519|1|algorithm|receipt signing key: nacl.signing.SigningKey
        intake = nacl.public.PrivateKey.generate()  #@PS py2-l1-x25519|ECDH-X25519|1|algorithm|intake key pair: nacl.public.PrivateKey
        return cls(receipts=receipts, intake=intake)

    def sign_receipt(self, receipt: bytes) -> bytes:
        """Sign the receipt a source takes away."""
        return self.receipts.sign(receipt).signature
