"""Combine fixed time-window statistics with bidirectional flow features.

Read JSON-lines metadata from collector.capture on standard input or a file.
"""

from __future__ import annotations

import argparse
import json
import logging
import math
import sqlite3
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, TextIO

from config.settings import (
    DEFAULT_FLOW_IDLE_TIMEOUT_SECONDS,
    DEFAULT_WINDOW_SECONDS,
)
from database.repositories import SQLiteStorage
from features.flow_features import flow_duration_seconds, flow_is_idle
from features.packet_features import parse_ip, parse_packet_length, parse_port


LOGGER = logging.getLogger("feature_extraction")
FLOW_PROTOCOLS = {"TCP", "UDP", "ICMP", "ICMPV6"}


@dataclass
class _Flow:
    flow_id: int
    first_seen: float
    last_seen: float
    src_ip: str
    dst_ip: str
    protocol: str
    src_port: int | None
    dst_port: int | None
    packet_count: int = 0
    byte_count: int = 0


@dataclass
class _Window:
    index: int
    start: float
    total_packets: int = 0
    total_bytes: int = 0
    tcp_packets: int = 0
    udp_packets: int = 0
    icmp_packets: int = 0
    destinations: set[str] = field(default_factory=set)
    ports: set[int] = field(default_factory=set)
    flow_durations: dict[int, float] = field(default_factory=dict)


def _parse_timestamp(value: Any) -> float:
    if not isinstance(value, str):
        raise ValueError("timestamp must be an ISO-8601 string")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def _window_time(epoch: float) -> str:
    return (
        datetime.fromtimestamp(epoch, tz=timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


class FeatureExtractor:
    """Aggregate observations into fixed windows and track active flows."""

    def __init__(
        self,
        window_seconds: float = DEFAULT_WINDOW_SECONDS,
        flow_idle_timeout: float = DEFAULT_FLOW_IDLE_TIMEOUT_SECONDS,
    ) -> None:
        if not math.isfinite(window_seconds) or window_seconds <= 0:
            raise ValueError("window_seconds must be greater than zero")
        if not math.isfinite(flow_idle_timeout) or flow_idle_timeout <= 0:
            raise ValueError("flow_idle_timeout must be greater than zero")

        self.window_seconds = window_seconds
        self.flow_idle_timeout = flow_idle_timeout
        self._window: _Window | None = None
        self._active_flows: dict[tuple[Any, ...], _Flow] = {}
        self._completed_flows: list[dict[str, Any]] = []
        self._next_flow_id = 1
        self._last_timestamp: float | None = None

    def process_record(self, record: Any) -> list[dict[str, Any]]:
        """Add one collector record and return any completed window summaries."""
        if not isinstance(record, dict):
            LOGGER.warning("Skipping a JSON record that is not an object")
            return []

        try:
            timestamp = _parse_timestamp(record.get("timestamp"))
        except (TypeError, ValueError, OverflowError, OSError) as exc:
            LOGGER.warning("Skipping a record with an invalid timestamp: %s", exc)
            return []

        if self._last_timestamp is not None and timestamp < self._last_timestamp:
            LOGGER.warning("Skipping an out-of-order packet observation")
            return []
        self._last_timestamp = timestamp

        packet_length = parse_packet_length(record.get("packet_length"))

        window_index = int(timestamp // self.window_seconds)
        completed: list[dict[str, Any]] = []
        if self._window is None:
            self._window = self._new_window(window_index)
        elif window_index > self._window.index:
            completed.append(self._summarize(self._window))
            self._expire_flows(timestamp)
            self._window = self._new_window(window_index)
        elif window_index < self._window.index:
            LOGGER.warning("Skipping a packet for an already completed time window")
            return completed

        self._window.total_packets += 1
        self._window.total_bytes += packet_length

        protocol = str(record.get("protocol", "OTHER")).upper()
        if protocol == "TCP":
            self._window.tcp_packets += 1
        elif protocol == "UDP":
            self._window.udp_packets += 1
        elif protocol in {"ICMP", "ICMPV6"}:
            self._window.icmp_packets += 1

        source_ip = parse_ip(record.get("src_ip"))
        destination_ip = parse_ip(record.get("dst_ip"))
        if destination_ip is not None:
            self._window.destinations.add(destination_ip)

        source_port = parse_port(record.get("src_port"))
        destination_port = parse_port(record.get("dst_port"))
        if protocol in {"TCP", "UDP"}:
            if source_port is not None:
                self._window.ports.add(source_port)
            if destination_port is not None:
                self._window.ports.add(destination_port)

        flow_key = self._flow_key(
            protocol,
            source_ip,
            destination_ip,
            source_port,
            destination_port,
        )
        if flow_key is not None:
            self._record_flow(flow_key, timestamp, packet_length)

        return completed

    def flush(self) -> dict[str, Any] | None:
        """Return the final partial window, if any."""
        if self._window is None:
            return None
        summary = self._summarize(self._window)
        self._window = None
        return summary

    def drain_completed_flows(self) -> list[dict[str, Any]]:
        """Return flow records finalized by inactivity and clear the pending list."""
        completed = self._completed_flows
        self._completed_flows = []
        return completed

    def flush_flows(self) -> list[dict[str, Any]]:
        """Finalize and return all flows still active at end of input."""
        for key, flow in list(self._active_flows.items()):
            self._finalize_flow(key, flow)
        self._active_flows.clear()
        return self.drain_completed_flows()

    def _new_window(self, index: int) -> _Window:
        return _Window(index=index, start=index * self.window_seconds)

    @staticmethod
    def _flow_key(
        protocol: str,
        source_ip: str | None,
        destination_ip: str | None,
        source_port: int | None,
        destination_port: int | None,
    ) -> tuple[Any, ...] | None:
        if protocol not in FLOW_PROTOCOLS or source_ip is None or destination_ip is None:
            return None

        source = (source_ip, source_port if protocol in {"TCP", "UDP"} else None)
        destination = (
            destination_ip,
            destination_port if protocol in {"TCP", "UDP"} else None,
        )
        endpoints = tuple(sorted((source, destination)))
        return protocol, endpoints

    def _record_flow(
        self, key: tuple[Any, ...], timestamp: float, packet_length: int
    ) -> None:
        flow = self._active_flows.get(key)
        if flow is not None and flow_is_idle(
            flow.last_seen, timestamp, self.flow_idle_timeout
        ):
            self._finalize_flow(key, flow)
            del self._active_flows[key]
            flow = None
        if flow is None:
            endpoints = key[1]
            src_ip, src_port = endpoints[0]
            dst_ip, dst_port = endpoints[1]
            flow = _Flow(
                flow_id=self._next_flow_id,
                first_seen=timestamp,
                last_seen=timestamp,
                src_ip=src_ip,
                dst_ip=dst_ip,
                protocol=key[0],
                src_port=src_port,
                dst_port=dst_port,
            )
            self._next_flow_id += 1
            self._active_flows[key] = flow
        else:
            flow.last_seen = timestamp
        flow.packet_count += 1
        flow.byte_count += packet_length

        assert self._window is not None
        self._window.flow_durations[flow.flow_id] = max(
            self._window.flow_durations.get(flow.flow_id, 0.0),
            flow_duration_seconds(flow.first_seen, timestamp),
        )

    def _expire_flows(self, timestamp: float) -> None:
        expired = [
            key
            for key, flow in self._active_flows.items()
            if flow_is_idle(flow.last_seen, timestamp, self.flow_idle_timeout)
        ]
        for key in expired:
            flow = self._active_flows.pop(key)
            self._finalize_flow(key, flow)

    def _finalize_flow(self, key: tuple[Any, ...], flow: _Flow) -> None:
        self._completed_flows.append(
            {
                "flow_key": json.dumps(key, separators=(",", ":")),
                "start_time": _window_time(flow.first_seen),
                "end_time": _window_time(flow.last_seen),
                "src_ip": flow.src_ip,
                "dst_ip": flow.dst_ip,
                "protocol": flow.protocol,
                "src_port": flow.src_port,
                "dst_port": flow.dst_port,
                "packet_count": flow.packet_count,
                "byte_count": flow.byte_count,
            }
        )

    def _summarize(self, window: _Window) -> dict[str, Any]:
        total_packets = window.total_packets
        durations = list(window.flow_durations.values())
        return {
            "window_start": _window_time(window.start),
            "window_end": _window_time(window.start + self.window_seconds),
            "total_packets": total_packets,
            "total_bytes": window.total_bytes,
            "average_packet_size": (
                window.total_bytes / total_packets if total_packets else 0.0
            ),
            "unique_destinations": len(window.destinations),
            "unique_ports": len(window.ports),
            "tcp_packet_ratio": (
                window.tcp_packets / total_packets if total_packets else 0.0
            ),
            "udp_packet_ratio": (
                window.udp_packets / total_packets if total_packets else 0.0
            ),
            "icmp_packet_count": window.icmp_packets,
            "connection_count": len(window.flow_durations),
            "mean_flow_duration_seconds": (
                sum(durations) / len(durations) if durations else 0.0
            ),
            "max_flow_duration_seconds": max(durations, default=0.0),
        }


def _process_stream(
    source: TextIO,
    extractor: FeatureExtractor,
    output: TextIO,
    storage: SQLiteStorage | None = None,
    store_packets: bool = False,
) -> None:
    for line_number, line in enumerate(source, start=1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            LOGGER.warning("Skipping invalid JSON on line %d: %s", line_number, exc)
            continue

        if store_packets and storage is not None and isinstance(record, dict):
            try:
                storage.store_packet(record)
            except (TypeError, ValueError) as exc:
                LOGGER.warning(
                    "Could not persist packet metadata on line %d: %s",
                    line_number,
                    exc,
                )

        for summary in extractor.process_record(record):
            if storage is not None:
                storage.store_window(summary)
            print(json.dumps(summary, separators=(",", ":")), file=output, flush=True)
        if storage is not None:
            for flow in extractor.drain_completed_flows():
                storage.store_flow(flow)

    final_summary = extractor.flush()
    if final_summary is not None:
        if storage is not None:
            storage.store_window(final_summary)
        print(json.dumps(final_summary, separators=(",", ":")), file=output, flush=True)
    if storage is not None:
        for flow in extractor.flush_flows():
            storage.store_flow(flow)
    else:
        extractor.flush_flows()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Aggregate collector JSONL into window and flow features."
    )
    parser.add_argument(
        "input",
        nargs="?",
        default="-",
        help="collector JSONL file, or - for standard input (default)",
    )
    parser.add_argument(
        "--window-seconds",
        type=float,
        default=DEFAULT_WINDOW_SECONDS,
        help="fixed UTC epoch-aligned window size in seconds (default: 10)",
    )
    parser.add_argument(
        "--flow-idle-timeout",
        type=float,
        default=DEFAULT_FLOW_IDLE_TIMEOUT_SECONDS,
        help="seconds of inactivity before a flow is treated as new (default: 60)",
    )
    parser.add_argument(
        "--database",
        help="SQLite database path for window and flow history",
    )
    parser.add_argument(
        "--store-packets",
        action="store_true",
        help="also save each input packet metadata record (requires --database)",
    )
    args = parser.parse_args()

    if args.store_packets and not args.database:
        parser.error("--store-packets requires --database")

    logging.basicConfig(
        level=logging.WARNING,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    try:
        extractor = FeatureExtractor(args.window_seconds, args.flow_idle_timeout)
    except ValueError as exc:
        parser.error(str(exc))

    try:
        if args.database:
            with SQLiteStorage(args.database) as storage:
                if args.input == "-":
                    _process_stream(
                        sys.stdin,
                        extractor,
                        sys.stdout,
                        storage,
                        args.store_packets,
                    )
                else:
                    with open(args.input, encoding="utf-8") as source:
                        _process_stream(
                            source,
                            extractor,
                            sys.stdout,
                            storage,
                            args.store_packets,
                        )
        elif args.input == "-":
            _process_stream(sys.stdin, extractor, sys.stdout)
        else:
            with open(args.input, encoding="utf-8") as source:
                _process_stream(source, extractor, sys.stdout)
    except (OSError, ValueError, sqlite3.Error) as exc:
        LOGGER.error("Feature extraction or SQLite persistence failed: %s", exc)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())