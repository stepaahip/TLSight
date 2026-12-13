"""LOG_LEVEL from the Settings page (roadmap D52) for the web process.

The worker publishes the effective level in `worker_status.settings_json`; web applies it on
a request, at most once per interval, so a change takes effect without a restart. Until the
worker reports a level, web keeps LOG_LEVEL from its own environment.
"""

from __future__ import annotations

import logging
import sqlite3
import time
from collections.abc import Callable

from tlsight.common.config import LOG_LEVELS
from tlsight.common.db import connect_ro
from tlsight.common.logs import set_log_level
from tlsight.web import queries

log = logging.getLogger(__name__)

CHECK_EVERY_SECONDS = 5.0


def published_level(data: dict | None) -> str | None:
    item = (data or {}).get("values", {}).get("LOG_LEVEL")
    value = item.get("value") if isinstance(item, dict) else None
    return value if value in LOG_LEVELS else None


class LogLevelSync:
    def __init__(self, db_path: str, clock: Callable[[], float] = time.monotonic) -> None:
        self._db_path = db_path
        self._clock = clock
        self._checked_at: float | None = None

    def maybe_apply(self) -> None:
        now = self._clock()
        if self._checked_at is not None and now - self._checked_at < CHECK_EVERY_SECONDS:
            return
        self._checked_at = now
        try:
            with connect_ro(self._db_path) as conn:
                level = published_level(queries.settings(conn))
        except sqlite3.Error:
            return
        if level is not None:
            set_log_level(level, log, "settings")
