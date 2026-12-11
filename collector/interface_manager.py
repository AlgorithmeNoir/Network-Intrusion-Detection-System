"""Helpers for discovering and validating capture interfaces."""

from scapy.all import get_if_list


def list_interfaces() -> list[str]:
    """Return interfaces Scapy can currently enumerate."""
    return sorted(set(get_if_list()))


def validate_interface(interface: str) -> str:
    """Return the requested interface or raise with the available choices."""
    interfaces = list_interfaces()
    if interface not in interfaces:
        choices = ", ".join(interfaces) if interfaces else "none detected"
        raise ValueError(f"Unknown interface {interface!r}. Available: {choices}")
    return interface
