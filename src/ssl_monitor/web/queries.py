"""Read-only queries for the UI, API and metrics. Constant SQL with parameters only."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from typing import Any

from ssl_monitor.common.clock import days_left, from_iso
from ssl_monitor.common.masking import mask_secrets

# Latest check per endpoint via the (endpoint_id, id DESC) index; alert state for the UI.
_ENDPOINTS_SQL = """
SELECT e.id, e.host, e.port, e.connect_ip, e.enabled, e.created_at,
       c.checked_at, c.ok, c.error, c.connected_ip, c.resolved_ips_json,
       c.not_after_utc, c.subject, c.issuer,
       a.state AS alert_state, a.consecutive_failures
FROM endpoints e
LEFT JOIN checks c ON c.id = (SELECT max(id) FROM checks WHERE endpoint_id = e.id)
LEFT JOIN alert_state a ON a.endpoint_id = e.id
ORDER BY e.id
"""

_EXPORT_SQL = "SELECT host, port, connect_ip FROM endpoints ORDER BY id"

_STATUS_SQL = """
SELECT started_at, heartbeat_at, version, commit_sha,
       last_cycle_started_at, last_cycle_finished_at, last_cycle_checked
FROM worker_status WHERE id = 1
"""


def _json_list(text: str | None) -> list[str] | None:
    if text is None:
        return None
    value = json.loads(text)
    return [str(v) for v in value] if isinstance(value, list) else None


def endpoints(conn: sqlite3.Connection, now: datetime) -> list[dict[str, Any]]:
    result = []
    for r in conn.execute(_ENDPOINTS_SQL).fetchall():
        not_after = r["not_after_utc"]
        checked = r["checked_at"] is not None
        result.append(
            {
                "id": r["id"],
                "host": r["host"],
                "port": r["port"],
                "connect_ip": r["connect_ip"],
                "enabled": bool(r["enabled"]),
                "created_at": r["created_at"],
                "last_checked_at": r["checked_at"],
                "last_ok": bool(r["ok"]) if checked else None,
                "last_error": mask_secrets(r["error"]) if r["error"] else None,
                "connected_ip": r["connected_ip"],
                "resolved_ips": _json_list(r["resolved_ips_json"]),
                "not_after_utc": not_after,
                "days_left": days_left(from_iso(not_after), now) if not_after else None,
                "subject": r["subject"],
                "issuer": r["issuer"],
                "alert_state": r["alert_state"],
                "consecutive_failures": r["consecutive_failures"],
            }
        )
    return result


def worker_status(conn: sqlite3.Connection) -> dict[str, Any] | None:
    row = conn.execute(_STATUS_SQL).fetchone()
    return dict(row) if row else None


def export_rows(conn: sqlite3.Connection) -> list[tuple[str, int, str | None]]:
    """All endpoints (enabled or not) in id order, for the CSV export."""
    return [(r["host"], r["port"], r["connect_ip"]) for r in conn.execute(_EXPORT_SQL)]
