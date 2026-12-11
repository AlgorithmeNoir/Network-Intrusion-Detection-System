"""Statistical anomaly detection using trailing traffic-window baselines."""

from __future__ import annotations

import math
from collections import deque
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4


STATISTICAL_METRICS = {
    "total_packets": "traffic_volume",
    "total_bytes": "traffic_volume",
    "unique_destinations": "destination_fanout",
    "unique_ports": "port_fanout",
    "connection_count": "connection_frequency",
}


class StatisticalDetector:
    """Compare each window with preceding windows using Z-score and IQR."""

    def __init__(
        self,
        minimum_baseline_windows: int = 20,
        history_size: int = 1000,
        z_score_threshold: float = 3.0,
        iqr_multiplier: float = 1.5,
    ) -> None:
        if (
            isinstance(minimum_baseline_windows, bool)
            or not isinstance(minimum_baseline_windows, int)
            or minimum_baseline_windows < 2
        ):
            raise ValueError("minimum_baseline_windows must be an integer of at least 2")
        if (
            isinstance(history_size, bool)
            or not isinstance(history_size, int)
            or history_size < minimum_baseline_windows
        ):
            raise ValueError(
                "history_size must be an integer at least minimum_baseline_windows"
            )
        if (
            isinstance(z_score_threshold, bool)
            or not isinstance(z_score_threshold, (int, float))
            or not math.isfinite(z_score_threshold)
            or z_score_threshold <= 0
        ):
            raise ValueError("z_score_threshold must be a positive finite number")
        if (
            isinstance(iqr_multiplier, bool)
            or not isinstance(iqr_multiplier, (int, float))
            or not math.isfinite(iqr_multiplier)
            or iqr_multiplier < 0
        ):
            raise ValueError("iqr_multiplier must be a non-negative finite number")

        self.minimum_baseline_windows = minimum_baseline_windows
        self.z_score_threshold = float(z_score_threshold)
        self.iqr_multiplier = float(iqr_multiplier)
        self._history: deque[dict[str, int]] = deque(maxlen=history_size)

    def evaluate(self, window: dict[str, Any]) -> list[dict[str, Any]]:
        """Score a validated window, then add it to the trailing baseline."""
        alerts = (
            self._score(window)
            if len(self._history) >= self.minimum_baseline_windows
            else []
        )
        self._history.append(
            {metric: window[metric] for metric in STATISTICAL_METRICS}
        )
        return alerts

    def _score(self, window: dict[str, Any]) -> list[dict[str, Any]]:
        alerts = []
        for metric, alert_type in STATISTICAL_METRICS.items():
            samples = [sample[metric] for sample in self._history]
            mean = sum(samples) / len(samples)
            variance = sum((sample - mean) ** 2 for sample in samples) / len(samples)
            std_dev = math.sqrt(variance)
            q1 = _percentile(samples, 0.25)
            q3 = _percentile(samples, 0.75)
            iqr = q3 - q1
            lower_bound = q1 - self.iqr_multiplier * iqr
            upper_bound = q3 + self.iqr_multiplier * iqr
            value = window[metric]

            if std_dev == 0:
                z_score = 0.0 if value == mean else None
                z_score_anomaly = value != mean
            else:
                z_score = (value - mean) / std_dev
                z_score_anomaly = abs(z_score) >= self.z_score_threshold
            iqr_anomaly = value < lower_bound or value > upper_bound
            methods = []
            if z_score_anomaly:
                methods.append("z_score")
            if iqr_anomaly:
                methods.append("iqr")
            if not methods:
                continue

            direction = "above" if value > mean else "below"
            alerts.append(
                {
                    "alert_id": str(uuid4()),
                    "alert_type": alert_type,
                    "severity": "medium",
                    "source": "aggregate",
                    "timestamp": _alert_timestamp(),
                    "reason": (
                        f"{metric} value {value} is statistically unusual "
                        f"({', '.join(methods)}; {direction} baseline mean {mean:.3f})."
                    ),
                    "status": "new",
                    "rule_id": f"statistical.{metric}",
                    "window_start": window["window_start"],
                    "window_end": window["window_end"],
                    "evidence": {
                        "metric": metric,
                        "value": value,
                        "methods": methods,
                        "baseline_windows": len(samples),
                        "mean": mean,
                        "std_dev": std_dev,
                        "z_score": z_score,
                        "z_score_threshold": self.z_score_threshold,
                        "q1": q1,
                        "q3": q3,
                        "iqr": iqr,
                        "lower_bound": lower_bound,
                        "upper_bound": upper_bound,
                    },
                }
            )
        return alerts


def _percentile(values: list[int], percentile: float) -> float:
    ordered = sorted(values)
    position = (len(ordered) - 1) * percentile
    lower_index = math.floor(position)
    upper_index = math.ceil(position)
    fraction = position - lower_index
    return ordered[lower_index] + (
        ordered[upper_index] - ordered[lower_index]
    ) * fraction


def _alert_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace(
        "+00:00", "Z"
    )
