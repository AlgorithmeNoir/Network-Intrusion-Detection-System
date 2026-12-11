"""SQLite persistence for packet metadata, traffic features, alerts, and baselines."""

from __future__ import annotations

import json
import math
import sqlite3
from pathlib import Path
from typing import Any

from config.settings import DEFAULT_DATABASE_COMMIT_INTERVAL
from database.db import Database

WINDOW_FIELDS = (
    "window_start",
    "window_end",
    "total_packets",
    "total_bytes",
    "average_packet_size",
    "unique_destinations",
    "unique_ports",
    "tcp_packet_ratio",
    "udp_packet_ratio",
    "icmp_packet_count",
    "connection_count",
    "mean_flow_duration_seconds",
    "max_flow_duration_seconds",
)


class SQLiteStorage(Database):
    """Persist NIDS records through parameterized repository operations."""

    def __init__(
        self,
        database_path: str | Path,
        commit_interval: int = DEFAULT_DATABASE_COMMIT_INTERVAL,
    ) -> None:
        if (
            isinstance(commit_interval, bool)
            or not isinstance(commit_interval, int)
            or commit_interval < 1
        ):
            raise ValueError("commit_interval must be a positive integer")

        super().__init__(database_path)
        self.commit_interval = commit_interval
        self._pending_writes = 0

    def __enter__(self) -> SQLiteStorage:
        return self

    def _write(self, sql: str, values: tuple[Any, ...]) -> sqlite3.Cursor:
        cursor = self.connection.execute(sql, values)
        self._pending_writes += 1
        if self._pending_writes >= self.commit_interval:
            self.commit()
        return cursor

    def commit(self) -> None:
        self.connection.commit()
        self._pending_writes = 0

    def store_packet(self, packet: dict[str, Any]) -> None:
        self._write(
            """
            INSERT INTO packet_events
                (timestamp, src_ip, dst_ip, protocol, src_port, dst_port, packet_length)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                _required_text(packet, "timestamp"),
                _optional_text(packet.get("src_ip")),
                _optional_text(packet.get("dst_ip")),
                _required_text(packet, "protocol"),
                _optional_int(packet.get("src_port")),
                _optional_int(packet.get("dst_port")),
                _optional_int(packet.get("packet_length")),
            ),
        )

    def store_flow(self, flow: dict[str, Any]) -> None:
        self._write(
            """
            INSERT INTO traffic_flows
                (flow_key, start_time, end_time, src_ip, dst_ip, protocol,
                 src_port, dst_port, packet_count, byte_count)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                _optional_text(flow.get("flow_key")),
                _required_text(flow, "start_time"),
                _required_text(flow, "end_time"),
                _required_text(flow, "src_ip"),
                _required_text(flow, "dst_ip"),
                _required_text(flow, "protocol"),
                _optional_int(flow.get("src_port")),
                _optional_int(flow.get("dst_port")),
                _required_nonnegative_int(flow, "packet_count"),
                _required_nonnegative_int(flow, "byte_count"),
            ),
        )

    def store_window(self, window: dict[str, Any]) -> None:
        values = tuple(window.get(field) for field in WINDOW_FIELDS)
        if any(value is None for value in values):
            raise ValueError("window is missing one or more feature fields")
        self._write(
            """
            INSERT INTO traffic_windows
                (window_start, window_end, total_packets, total_bytes,
                 average_packet_size, unique_destinations, unique_ports,
                 tcp_packet_ratio, udp_packet_ratio, icmp_packet_count,
                 connection_count, mean_flow_duration_seconds,
                 max_flow_duration_seconds)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            values,
        )

    def store_alert(self, alert: dict[str, Any]) -> None:
        self._write(
            """
            INSERT INTO anomalies
                (id, timestamp, source, anomaly_type, score, severity, explanation,
                 status, rule_id, window_start, window_end, evidence_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                _required_text(alert, "alert_id"),
                _required_text(alert, "timestamp"),
                _required_text(alert, "source"),
                _required_text(alert, "alert_type"),
                alert.get("score"),
                _required_text(alert, "severity"),
                _required_text(alert, "reason"),
                _required_text(alert, "status"),
                _optional_text(alert.get("rule_id")),
                _optional_text(alert.get("window_start")),
                _optional_text(alert.get("window_end")),
                json.dumps(alert.get("evidence", {}), separators=(",", ":")),
            ),
        )

    def update_alert_status(self, alert_id: str, status: str) -> None:
        if status not in {"new", "reviewed", "resolved"}:
            raise ValueError("status must be new, reviewed, or resolved")
        cursor = self._write(
            "UPDATE anomalies SET status = ? WHERE id = ?",
            (status, alert_id),
        )
        if cursor.rowcount == 0:
            raise ValueError(f"unknown alert_id: {alert_id}")

    def get_recent_alerts(
        self, limit: int = 100, status: str | None = None
    ) -> list[dict[str, Any]]:
        limit = _positive_limit(limit)
        if status is not None and status not in {"new", "reviewed", "resolved"}:
            raise ValueError("status must be new, reviewed, or resolved")
        if status is None:
            rows = self.connection.execute(
                """
                SELECT id, timestamp, source, anomaly_type, score, severity,
                       explanation, status, rule_id, window_start, window_end,
                       evidence_json
                FROM anomalies
                ORDER BY timestamp DESC, id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        else:
            rows = self.connection.execute(
                """
                SELECT id, timestamp, source, anomaly_type, score, severity,
                       explanation, status, rule_id, window_start, window_end,
                       evidence_json
                FROM anomalies
                WHERE status = ?
                ORDER BY timestamp DESC, id DESC
                LIMIT ?
                """,
                (status, limit),
            ).fetchall()
        alerts = []
        for row in rows:
            alert = dict(row)
            alert["evidence"] = json.loads(alert.pop("evidence_json"))
            alerts.append(alert)
        return alerts

    def get_traffic_windows(self, limit: int = 1000) -> list[dict[str, Any]]:
        limit = _positive_limit(limit)
        rows = self.connection.execute(
            """
            SELECT id, window_start, window_end, total_packets, total_bytes,
                   average_packet_size, unique_destinations, unique_ports,
                   tcp_packet_ratio, udp_packet_ratio, icmp_packet_count,
                   connection_count, mean_flow_duration_seconds,
                   max_flow_duration_seconds
            FROM traffic_windows
            ORDER BY window_start DESC, id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(row) for row in rows]

    def get_traffic_flows(self, limit: int = 1000) -> list[dict[str, Any]]:
        limit = _positive_limit(limit)
        rows = self.connection.execute(
            """
            SELECT id, flow_key, start_time, end_time, src_ip, dst_ip, protocol,
                   src_port, dst_port, packet_count, byte_count
            FROM traffic_flows
            ORDER BY end_time DESC, id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(row) for row in rows]

    def get_packet_events(self, limit: int = 1000) -> list[dict[str, Any]]:
        limit = _positive_limit(limit)
        rows = self.connection.execute(
            """
            SELECT id, timestamp, src_ip, dst_ip, protocol, src_port, dst_port,
                   packet_length
            FROM packet_events
            ORDER BY timestamp DESC, id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(row) for row in rows]

    def save_baseline(
        self,
        metric_name: str,
        sample_count: int,
        mean: float,
        std_dev: float,
        updated_at: str,
        scope_key: str = "global",
    ) -> None:
        if not isinstance(metric_name, str) or not metric_name:
            raise ValueError("metric_name must be a non-empty string")
        if not isinstance(scope_key, str) or not scope_key:
            raise ValueError("scope_key must be a non-empty string")
        if isinstance(sample_count, bool) or not isinstance(sample_count, int):
            raise ValueError("sample_count must be a non-negative integer")
        if sample_count < 0:
            raise ValueError("sample_count must be a non-negative integer")
        if (
            isinstance(mean, bool)
            or not isinstance(mean, (int, float))
            or not math.isfinite(mean)
        ):
            raise ValueError("mean must be a finite number")
        if (
            isinstance(std_dev, bool)
            or not isinstance(std_dev, (int, float))
            or not math.isfinite(std_dev)
            or std_dev < 0
        ):
            raise ValueError("std_dev must be a non-negative finite number")
        if not isinstance(updated_at, str) or not updated_at:
            raise ValueError("updated_at must be a non-empty string")
        self._write(
            """
            INSERT INTO baseline_stats
                (metric_name, scope_key, sample_count, mean, std_dev, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(metric_name, scope_key) DO UPDATE SET
                sample_count = excluded.sample_count,
                mean = excluded.mean,
                std_dev = excluded.std_dev,
                updated_at = excluded.updated_at
            """,
            (
                metric_name,
                scope_key,
                sample_count,
                mean,
                std_dev,
                updated_at,
            ),
        )

    def get_baseline(
        self, metric_name: str, scope_key: str = "global"
    ) -> dict[str, Any] | None:
        row = self.connection.execute(
            """
            SELECT metric_name, scope_key, sample_count, mean, std_dev, updated_at
            FROM baseline_stats
            WHERE metric_name = ? AND scope_key = ?
            """,
            (metric_name, scope_key),
        ).fetchone()
        return dict(row) if row is not None else None


def _required_text(record: dict[str, Any], field: str) -> str:
    value = record.get(field)
    if not isinstance(value, str) or not value:
        raise ValueError(f"{field} must be a non-empty string")
    return value


def _positive_limit(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError("limit must be a positive integer")
    return value


def _optional_text(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("optional text fields must be strings")
    return value


def _optional_int(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("optional integer fields must be integers")
    return value


def _required_nonnegative_int(record: dict[str, Any], field: str) -> int:
    value = record.get(field)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{field} must be a non-negative integer")
    return value
