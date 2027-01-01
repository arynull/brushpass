import sys
from datetime import timedelta
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from brushpass.ttl import TTLError, parse_ttl


def test_configured_max_ttl_is_enforced():
    assert parse_ttl("30m", "1h") == timedelta(minutes=30)
    assert parse_ttl("1h", "1h") == timedelta(hours=1)
    with pytest.raises(TTLError, match="max_ttl"):
        parse_ttl("12h", "1h")


def test_configured_max_ttl_cannot_raise_hard_cap():
    with pytest.raises(TTLError, match="maximum"):
        parse_ttl("48h", "7d")


def test_invalid_max_ttl_fails_closed():
    for bad in ("banana", "0h", 3600):
        with pytest.raises(TTLError):
            parse_ttl("30m", bad)


def test_non_string_ttl_is_a_clean_error():
    with pytest.raises(TTLError):
        parse_ttl(2, "24h")
