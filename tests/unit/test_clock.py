from datetime import UTC, datetime, timedelta, timezone

import pytest

from ssl_monitor.common.clock import from_iso, to_iso, utc_now


def test_round_trip():
    value = datetime(2026, 12, 8, 2, 28, 33, tzinfo=UTC)

    assert to_iso(value) == "2026-12-08T02:28:33Z"
    assert from_iso("2026-12-08T02:28:33Z") == value


def test_converts_to_utc():
    kyiv = timezone(timedelta(hours=2))

    assert to_iso(datetime(2026, 12, 8, 4, 0, tzinfo=kyiv)) == "2026-12-08T02:00:00Z"


def test_naive_is_refused():
    with pytest.raises(ValueError, match="timezone-aware"):
        to_iso(datetime(2026, 12, 8))  # noqa: DTZ001 - the point of the test


def test_now_has_no_microseconds():
    assert utc_now().microsecond == 0
