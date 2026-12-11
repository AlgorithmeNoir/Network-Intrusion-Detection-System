"""Explainable rule and statistical detection for network traffic windows.

Consumes JSONL window summaries from features.window_features and writes
structured JSONL alerts.
"""

from __future__ import annotations

import argparse
import json
import logging
import math
import sqlite3
import sys
from datetime import datetime, timezone
from typing import Any, TextIO
from uuid import uuid4

from database.repositories import SQLiteStorage
from detection.rules import RuleThresholds
from detection.statistical import StatisticalDetector


LOGGER = logging.getLogger("detection_engine")


class RuleBasedDetector:
    """Evaluate windows against static rules and trailing statistical baselines."""

    def __init__(
        self,
        thresholds: RuleThresholds | None = None,
        statistical_detector: StatisticalDetector | None = None,
    ) -> None:
        self.thresholds = thresholds or RuleThresholds()
        self.statistical_detector = statistical_detector or StatisticalDetector()

    def evaluate(self, features: Any) -> list[dict[str, Any]]:
        """Return structured alerts for a valid window feature record."""
        try:
            window = _validated_window(features)
        except ValueError as exc:
            LOGGER.warning("Skipping invalid feature window: %s", exc)
            return []

        packet_count = window["total_packets"]
        checks: list[
            tuple[bool, str, str, str, str, dict[str, int | float]]
        ] = [
            (
                window["total_packets"] > self.thresholds.max_packets,
                "traffic_volume.total_packets",
                "traffic_volume",
                "high",
                f"Packet count {window['total_packets']} exceeds the configured limit "
                f"of {self.thresholds.max_packets} per window.",
                {
                    "total_packets": window["total_packets"],
                    "limit": self.thresholds.max_packets,
                },
            ),
            (
                window["total_bytes"] > self.thresholds.max_bytes,
                "traffic_volume.total_bytes",
                "traffic_volume",
                "medium",
                f"Traffic volume {window['total_bytes']} bytes exceeds the configured "
                f"limit of {self.thresholds.max_bytes} bytes per window.",
                {
                    "total_bytes": window["total_bytes"],
                    "limit": self.thresholds.max_bytes,
                },
            ),
            (
                window["unique_destinations"] > self.thresholds.max_unique_destinations,
                "destination_fanout.unique_destinations",
                "destination_fanout",
                "medium",
                f"Unique destination count {window['unique_destinations']} exceeds "
                f"the configured limit of {self.thresholds.max_unique_destinations}.",
                {
                    "unique_destinations": window["unique_destinations"],
                    "limit": self.thresholds.max_unique_destinations,
                },
            ),
            (
                window["unique_ports"] > self.thresholds.max_unique_ports,
                "port_fanout.unique_ports",
                "port_fanout",
                "medium",
                f"Unique port count {window['unique_ports']} exceeds the configured "
                f"limit of {self.thresholds.max_unique_ports}.",
                {
                    "unique_ports": window["unique_ports"],
                    "limit": self.thresholds.max_unique_ports,
                },
            ),
            (
                window["connection_count"] > self.thresholds.max_connections,
                "connection_frequency.connection_count",
                "connection_frequency",
                "high",
                f"Connection count {window['connection_count']} exceeds the configured "
                f"limit of {self.thresholds.max_connections} per window.",
                {
                    "connection_count": window["connection_count"],
                    "limit": self.thresholds.max_connections,
                },
            ),
        ]

        if packet_count >= self.thresholds.min_packets_for_protocol_ratio:
            icmp_ratio = window["icmp_packet_count"] / packet_count
            checks.extend(
                [
                    (
                        window["udp_packet_ratio"] > self.thresholds.max_udp_ratio,
                        "protocol_distribution.udp_packet_ratio",
                        "protocol_distribution",
                        "low",
                        f"UDP packet ratio {window['udp_packet_ratio']:.3f} exceeds "
                        f"the configured limit of {self.thresholds.max_udp_ratio:.3f}.",
                        {
                            "udp_packet_ratio": window["udp_packet_ratio"],
                            "limit": self.thresholds.max_udp_ratio,
                        },
                    ),
                    (
                        icmp_ratio > self.thresholds.max_icmp_ratio,
                        "protocol_distribution.icmp_packet_ratio",
                        "protocol_distribution",
                        "medium",
                        f"ICMP packet ratio {icmp_ratio:.3f} exceeds the configured "
                        f"limit of {self.thresholds.max_icmp_ratio:.3f}.",
                        {
                            "icmp_packet_ratio": icmp_ratio,
                            "limit": self.thresholds.max_icmp_ratio,
                        },
                    ),
                ]
            )

        timestamp = _alert_timestamp()
        alerts = [
            {
                "alert_id": str(uuid4()),
                "alert_type": alert_type,
                "severity": severity,
                "source": "aggregate",
                "timestamp": timestamp,
                "reason": reason,
                "status": "new",
                "rule_id": rule_id,
                "window_start": window["window_start"],
                "window_end": window["window_end"],
                "evidence": evidence,
            }
            for matched, rule_id, alert_type, severity, reason, evidence in checks
            if matched
        ]
        alerts.extend(self.statistical_detector.evaluate(window))
        return alerts


def _validated_window(features: Any) -> dict[str, Any]:
    if not isinstance(features, dict):
        raise ValueError("record must be a JSON object")

    window_start = features.get("window_start")
    window_end = features.get("window_end")
    if not isinstance(window_start, str) or not isinstance(window_end, str):
        raise ValueError("window_start and window_end must be strings")

    try:
        start_time = _parse_timestamp(window_start)
        end_time = _parse_timestamp(window_end)
    except ValueError as exc:
        raise ValueError(f"invalid window timestamp: {exc}") from exc
    if end_time < start_time:
        raise ValueError("window_end cannot precede window_start")

    values: dict[str, Any] = {
        "window_start": window_start,
        "window_end": window_end,
    }
    for field in (
        "total_packets",
        "total_bytes",
        "unique_destinations",
        "unique_ports",
        "connection_count",
        "icmp_packet_count",
    ):
        value = features.get(field)
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"{field} must be a non-negative number")
        if value < 0:
            raise ValueError(f"{field} must be a non-negative number")
        values[field] = value

    for field in ("tcp_packet_ratio", "udp_packet_ratio"):
        value = features.get(field)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"{field} must be between 0 and 1")
        if not math.isfinite(value) or not 0 <= value <= 1:
            raise ValueError(f"{field} must be between 0 and 1")
        values[field] = value

    if values["icmp_packet_count"] > values["total_packets"]:
        raise ValueError("icmp_packet_count cannot exceed total_packets")
    if values["total_packets"] == 0 and (
        values["tcp_packet_ratio"] != 0 or values["udp_packet_ratio"] != 0
    ):
        raise ValueError("protocol ratios must be zero when total_packets is zero")
    return values


def _parse_timestamp(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError(f"{value!r} is not ISO-8601") from None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _alert_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace(
        "+00:00", "Z"
    )


def _process_stream(
    source: TextIO,
    detector: RuleBasedDetector,
    output: TextIO,
    storage: SQLiteStorage | None = None,
) -> None:
    for line_number, line in enumerate(source, start=1):
        if not line.strip():
            continue
        try:
            features = json.loads(line)
        except json.JSONDecodeError as exc:
            LOGGER.warning("Skipping invalid JSON on line %d: %s", line_number, exc)
            continue
        alerts = detector.evaluate(features)
        for alert in alerts:
            if storage is not None:
                storage.store_alert(alert)
            print(json.dumps(alert, separators=(",", ":")), file=output, flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Apply explainable Level 1 rules to window-feature JSONL output."
        )
    )
    parser.add_argument(
        "input",
        nargs="?",
        default="-",
        help="window feature JSONL file, or - for standard input (default)",
    )
    parser.add_argument("--max-packets", type=int, default=1000)
    parser.add_argument("--max-bytes", type=int, default=10_000_000)
    parser.add_argument("--max-unique-destinations", type=int, default=100)
    parser.add_argument("--max-unique-ports", type=int, default=100)
    parser.add_argument("--max-connections", type=int, default=500)
    parser.add_argument("--max-udp-ratio", type=float, default=0.9)
    parser.add_argument("--max-icmp-ratio", type=float, default=0.25)
    parser.add_argument("--min-packets-for-protocol-ratio", type=int, default=20)
    parser.add_argument("--min-baseline-windows", type=int, default=20)
    parser.add_argument("--baseline-history", type=int, default=1000)
    parser.add_argument("--z-score-threshold", type=float, default=3.0)
    parser.add_argument("--iqr-multiplier", type=float, default=1.5)
    parser.add_argument(
        "--database",
        help="SQLite database path for anomaly alert history",
    )
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.WARNING,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    try:
        thresholds = RuleThresholds(
            max_packets=args.max_packets,
            max_bytes=args.max_bytes,
            max_unique_destinations=args.max_unique_destinations,
            max_unique_ports=args.max_unique_ports,
            max_connections=args.max_connections,
            max_udp_ratio=args.max_udp_ratio,
            max_icmp_ratio=args.max_icmp_ratio,
            min_packets_for_protocol_ratio=args.min_packets_for_protocol_ratio,
        )
        statistical_detector = StatisticalDetector(
            minimum_baseline_windows=args.min_baseline_windows,
            history_size=args.baseline_history,
            z_score_threshold=args.z_score_threshold,
            iqr_multiplier=args.iqr_multiplier,
        )
        detector = RuleBasedDetector(thresholds, statistical_detector)
    except ValueError as exc:
        parser.error(str(exc))

    try:
        if args.database:
            with SQLiteStorage(args.database) as storage:
                if args.input == "-":
                    _process_stream(sys.stdin, detector, sys.stdout, storage)
                else:
                    with open(args.input, encoding="utf-8") as source:
                        _process_stream(source, detector, sys.stdout, storage)
        elif args.input == "-":
            _process_stream(sys.stdin, detector, sys.stdout)
        else:
            with open(args.input, encoding="utf-8") as source:
                _process_stream(source, detector, sys.stdout)
    except (OSError, sqlite3.Error, ValueError) as exc:
        LOGGER.error("Detection or SQLite persistence failed: %s", exc)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())