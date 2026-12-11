"""Small helpers shared by flow tracking and window aggregation."""


def flow_duration_seconds(first_seen: float, last_seen: float) -> float:
    """Return a non-negative observed flow duration in seconds."""
    return max(0.0, last_seen - first_seen)


def flow_is_idle(last_seen: float, timestamp: float, idle_timeout: float) -> bool:
    """Return whether a flow exceeded its inactivity timeout."""
    return timestamp - last_seen > idle_timeout
