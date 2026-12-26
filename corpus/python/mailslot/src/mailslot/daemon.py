"""The mailslot daemon entry point."""

from __future__ import annotations

import argparse
import logging
from pathlib import Path

import nacl.utils

from . import courier, desks, ledger, notices, passphrase, slips, tickets, trays
from .identity import SlotIdentity
from .settings import Settings

logger = logging.getLogger("mailslot")

DEFAULT_CONFIG = "config/mailslot.yaml"


def run(config_path: str) -> int:
    """Start a slot: load settings, build its keys, take one probe slip."""
    settings = Settings.load(config_path)
    identity = SlotIdentity.generate()
    tray = trays.open_tray(settings.store, nacl.utils.random(32))

    slip = slips.tidy("The minutes of the  March meeting were changed afterwards.").encode()
    name = ledger.name_of(slip)
    kept = tray.drop(name, slip)
    if tray.take(name) != slip:
        raise RuntimeError("probe slip did not survive the tray")

    forwarded = courier.forward(identity.intake.public_key, slip)
    sheet = courier.offline_sheet(nacl.utils.random(32), slip)
    receipt = identity.sign_receipt(f"{name} slot={settings.slot}".encode())
    record = passphrase.enrol("correct horse battery staple")
    passphrase.check(record, "correct horse battery staple")

    logger.info(
        "slot ready store=%s cipher=%s name=%s kept=%dB forwarded=%dB sheet=%dB receipt=%dB "
        "mark=%s page=%s ticket=%dch session=%dB desk_open=%s",
        settings.store,
        settings.slip_cipher,
        name[:12],
        kept,
        len(forwarded),
        len(sheet),
        len(receipt),
        ledger.shelf_mark(slip, b"city")[:8],
        ledger.page_checksum(receipt)[:12],
        len(tickets.claim_ticket()),
        len(tickets.editor_session()),
        desks.is_open(10),
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="mailslot", description="sealed drop box for a newsroom", epilog=notices.UPGRADE
    )
    parser.add_argument("--config", default=DEFAULT_CONFIG, help="path to the slot config")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    if not Path(args.config).exists():
        parser.error(f"config not found: {args.config}")
    return run(args.config)


if __name__ == "__main__":
    raise SystemExit(main())
