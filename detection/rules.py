"""Threshold configuration for explainable rule-based detection."""

from __future__ import annotations

import math
from dataclasses import dataclass


@dataclass(frozen=True)
class RuleThresholds:
    """Configurable limits for the explainable first-stage rules."""

    max_packets: int = 1000
    max_bytes: int = 10_000_000
    max_unique_destinations: int = 100
    max_unique_ports: int = 100
    max_connections: int = 500
    max_udp_ratio: float = 0.9
    max_icmp_ratio: float = 0.25
    min_packets_for_protocol_ratio: int = 20

    def __post_init__(self) -> None:
        integer_limits = (
            self.max_packets,
            self.max_bytes,
            self.max_unique_destinations,
            self.max_unique_ports,
            self.max_connections,
            self.min_packets_for_protocol_ratio,
        )
        if any(
            isinstance(value, bool) or not isinstance(value, int)
            for value in integer_limits
        ):
            raise ValueError("count thresholds must be integers")
        if any(value <= 0 for value in integer_limits):
            raise ValueError("count thresholds must be positive integers")
        if (
            isinstance(self.max_udp_ratio, bool)
            or not isinstance(self.max_udp_ratio, (int, float))
            or not math.isfinite(self.max_udp_ratio)
            or not 0 <= self.max_udp_ratio <= 1
        ):
            raise ValueError("max_udp_ratio must be between 0 and 1")
        if (
            isinstance(self.max_icmp_ratio, bool)
            or not isinstance(self.max_icmp_ratio, (int, float))
            or not math.isfinite(self.max_icmp_ratio)
            or not 0 <= self.max_icmp_ratio <= 1
        ):
            raise ValueError("max_icmp_ratio must be between 0 and 1")
