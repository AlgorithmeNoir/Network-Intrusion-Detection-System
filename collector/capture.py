"""Passively collect network packet metadata from an authorized interface."""

from __future__ import annotations

import argparse
import json
import logging
import sqlite3
from typing import Any

from scapy.all import sniff
from collector.interface_manager import validate_interface
from collector.packet_parser import extract_metadata
from database.repositories import SQLiteStorage


LOGGER = logging.getLogger("collector.capture")


def handle_packet(packet: Any, storage: SQLiteStorage | None = None) -> None:
    """Write one observation as JSON; malformed packets do not stop capture."""
    try:
        metadata = extract_metadata(packet)
    except Exception:
        LOGGER.warning("Skipping a packet that could not be decoded", exc_info=True)
        return

    if storage is not None:
        try:
            storage.store_packet(metadata)
        except (sqlite3.Error, TypeError, ValueError):
            LOGGER.error("Could not persist packet metadata", exc_info=True)
    print(json.dumps(metadata, separators=(",", ":")), flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Passively collect packet metadata from an authorized interface."
    )
    parser.add_argument(
        "--interface",
        required=True,
        help="network interface to monitor (must be authorized)",
    )
    parser.add_argument(
        "--database",
        help="SQLite database path (required when --store-packets is used)",
    )
    parser.add_argument(
        "--store-packets",
        action="store_true",
        help="persist each captured packet's metadata in SQLite",
    )
    args = parser.parse_args()
    if args.store_packets and not args.database:
        parser.error("--store-packets requires --database")
    try:
        args.interface = validate_interface(args.interface)
    except ValueError as exc:
        parser.error(str(exc))

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    LOGGER.info("Starting capture on interface %s", args.interface)

    try:
        if args.store_packets:
            with SQLiteStorage(args.database) as storage:
                try:
                    sniff(
                        iface=args.interface,
                        prn=lambda packet: handle_packet(packet, storage),
                        store=False,
                    )
                except KeyboardInterrupt:
                    LOGGER.info("Capture stopped by user")
        else:
            try:
                sniff(iface=args.interface, prn=handle_packet, store=False)
            except KeyboardInterrupt:
                LOGGER.info("Capture stopped by user")
    except (OSError, sqlite3.Error) as exc:
        LOGGER.error("Capture or SQLite persistence failed: %s", exc)
        return 1
    except Exception as exc:
        LOGGER.error("Capture failed on interface %s: %s", args.interface, exc)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())