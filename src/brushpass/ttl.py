"""TTL parsing and time utilities for brushpass.

Supported formats: 30s, 15m, 2h, 7d, 1w
Default: 2h
Maximum: 24h
"""

import re
from datetime import UTC, datetime, timedelta

from .config import MAX_TTL

TTL_PATTERN = re.compile(r"^(?P<value>\d+)(?P<unit>[smhdw])$")

# Unit to seconds mapping
UNIT_SECONDS = {
    "s": 1,
    "m": 60,
    "h": 3600,
    "d": 86400,
    "w": 604800,
}

# Max TTL in seconds (24 hours)
MAX_TTL_SECONDS = 24 * 3600


class TTLError(Exception):
    """Invalid TTL format or value."""

    pass


def _duration_seconds(value_str: str, what: str) -> int:
    if not isinstance(value_str, str):
        raise TTLError(
            f"Invalid {what}: {value_str!r}. Expected: <number><unit> where unit is s/m/h/d/w"
        )
    match = TTL_PATTERN.match(value_str.strip())
    if not match:
        raise TTLError(
            f"Invalid {what} format: '{value_str}'. "
            "Expected: <number><unit> where unit is s/m/h/d/w"
        )
    value = int(match.group("value"))
    if value <= 0:
        raise TTLError(f"{what} must be positive")
    return value * UNIT_SECONDS[match.group("unit")]


def parse_ttl(ttl_str: str, max_ttl_str: str | None = None) -> timedelta:
    """Parse a TTL string into a timedelta.

    Args:
        ttl_str: TTL string like "30m", "2h", "7d"
        max_ttl_str: configured ``max_ttl`` cap, when set. It can only
            lower the hard 24h maximum, never raise it, and an invalid
            value fails closed instead of being ignored.

    Returns:
        timedelta representing the duration

    Raises:
        TTLError: If format is invalid or TTL exceeds maximum
    """
    seconds = _duration_seconds(ttl_str, "TTL")

    if seconds > MAX_TTL_SECONDS:
        raise TTLError(f"TTL exceeds maximum of {MAX_TTL} ({MAX_TTL_SECONDS} seconds)")

    if max_ttl_str is not None:
        max_seconds = _duration_seconds(max_ttl_str, "max_ttl")
        if seconds > max_seconds:
            raise TTLError(f"TTL exceeds configured max_ttl of {max_ttl_str}")

    return timedelta(seconds=seconds)


def ttl_to_seconds(ttl_str: str) -> int:
    """Parse TTL and return seconds."""
    delta = parse_ttl(ttl_str)
    return int(delta.total_seconds())


def format_expiry(expires_at: datetime, now: datetime | None = None) -> str:
    """Format time until expiry in human-readable form."""
    if now is None:
        now = datetime.now(UTC)

    delta = expires_at - now

    if delta.total_seconds() <= 0:
        return "expired"

    total_seconds = int(delta.total_seconds())

    if total_seconds < 60:
        return f"{total_seconds}s"
    elif total_seconds < 3600:
        minutes = total_seconds // 60
        return f"{minutes}m"
    elif total_seconds < 86400:
        hours = total_seconds // 3600
        minutes = (total_seconds % 3600) // 60
        if minutes > 0:
            return f"{hours}h{minutes}m"
        return f"{hours}h"
    else:
        days = total_seconds // 86400
        hours = (total_seconds % 86400) // 3600
        if hours > 0:
            return f"{days}d{hours}h"
        return f"{days}d"
