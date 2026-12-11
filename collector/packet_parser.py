"""Convert Scapy packets into compact, payload-free metadata records."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6


LOGGER = logging.getLogger("collector.packet_parser")


def _find_icmpv6_layer(packet: Any) -> Any | None:
    for layer_type in packet.layers():
        if layer_type.__name__.startswith("ICMPv6"):
            layer = packet.getlayer(layer_type)
            if hasattr(layer, "type") and hasattr(layer, "code"):
                return layer
    return None


def _observation_time(packet: Any) -> str:
    """Return capture time in UTC, falling back to the current time."""
    try:
        timestamp = datetime.fromtimestamp(float(packet.time), tz=timezone.utc)
    except (AttributeError, TypeError, ValueError, OverflowError, OSError):
        timestamp = datetime.now(timezone.utc)
    return timestamp.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def extract_metadata(packet: Any) -> dict[str, Any]:
    """Extract IP and transport metadata without retaining packet payloads."""
    metadata: dict[str, Any] = {
        "timestamp": _observation_time(packet),
        "ip_version": None,
        "src_ip": None,
        "dst_ip": None,
        "protocol": "OTHER",
        "src_port": None,
        "dst_port": None,
        "icmp_type": None,
        "icmp_code": None,
        "packet_length": None,
    }

    if packet.haslayer(IP):
        ip_layer = packet[IP]
        metadata.update(
            ip_version=4,
            src_ip=str(ip_layer.src),
            dst_ip=str(ip_layer.dst),
        )
    elif packet.haslayer(IPv6):
        ip_layer = packet[IPv6]
        metadata.update(
            ip_version=6,
            src_ip=str(ip_layer.src),
            dst_ip=str(ip_layer.dst),
        )

    if packet.haslayer(TCP):
        transport_layer = packet[TCP]
        metadata.update(
            protocol="TCP",
            src_port=int(transport_layer.sport),
            dst_port=int(transport_layer.dport),
        )
    elif packet.haslayer(UDP):
        transport_layer = packet[UDP]
        metadata.update(
            protocol="UDP",
            src_port=int(transport_layer.sport),
            dst_port=int(transport_layer.dport),
        )
    elif packet.haslayer(ICMP):
        icmp_layer = packet[ICMP]
        metadata.update(
            protocol="ICMP",
            icmp_type=int(icmp_layer.type),
            icmp_code=int(icmp_layer.code),
        )
    else:
        icmp_layer = _find_icmpv6_layer(packet)
        if icmp_layer is not None:
            metadata.update(
                protocol="ICMPv6",
                icmp_type=int(icmp_layer.type),
                icmp_code=int(icmp_layer.code),
            )

    try:
        metadata["packet_length"] = len(packet)
    except Exception:
        LOGGER.debug("Could not determine packet length", exc_info=True)

    return metadata
