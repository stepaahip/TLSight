"""Read-only queries for the UI, API and metrics. Constant SQL with parameters only."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta
from typing import Any

from tlsight.common.clock import days_left, from_iso, to_iso, utc_now
from tlsight.common.masking import mask_secrets
from tlsight.web import dn

# Latest check per endpoint via the (endpoint_id, id DESC) index; alert state for the UI.
_ENDPOINTS_SQL = """
SELECT e.id, e.host, e.port, e.connect_ip, e.enabled, e.created_at,
       c.checked_at, c.ok, c.error, c.connected_ip, c.resolved_ips_json,
       c.not_after_utc, c.subject, c.issuer, c.trust_status,
       json_extract(c.details_json, '$.trust.reason') AS trust_reason,
       json_extract(c.details_json, '$.trust.custom_ca') AS trust_custom_ca,
       a.state AS alert_state, a.consecutive_failures
FROM endpoints e
LEFT JOIN checks c ON c.id = (SELECT max(id) FROM checks WHERE endpoint_id = e.id)
LEFT JOIN alert_state a ON a.endpoint_id = e.id
ORDER BY e.id
"""

_EXPORT_SQL = "SELECT host, port, connect_ip FROM endpoints ORDER BY id"

_ALERT_COUNTS_SQL = "SELECT status, count(*) AS n FROM alerts_sent GROUP BY status"

_STATUS_SQL = """
SELECT started_at, heartbeat_at, version, commit_sha, email_alerts,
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
                "issuer_short": dn.short_name(r["issuer"]),
                "trust_status": r["trust_status"],
                "trust_reason": mask_secrets(r["trust_reason"]) if r["trust_reason"] else None,
                "trust_custom_ca": bool(r["trust_custom_ca"]),
                "alert_state": r["alert_state"],
                "consecutive_failures": r["consecutive_failures"],
            }
        )
    return result


def worker_status(conn: sqlite3.Connection, now: datetime | None = None) -> dict[str, Any] | None:
    """Worker status row; `heartbeat_age_seconds` lets the UI warn about a silent worker
    without trusting the browser's clock."""
    row = conn.execute(_STATUS_SQL).fetchone()
    if row is None:
        return None
    status = dict(row)
    heartbeat = status.get("heartbeat_at")
    status["heartbeat_age_seconds"] = (
        int(((now or utc_now()) - from_iso(heartbeat)).total_seconds()) if heartbeat else None
    )
    status["next_cycle_at"] = _next_cycle_at(status, settings(conn))
    return status


def _next_cycle_at(status: dict[str, Any], published: dict[str, Any] | None) -> str | None:
    """When the worker starts its next cycle: the end of the last cycle (or the worker start,
    if later) plus the current interval, as the loop computes it. None while a cycle runs or
    before the worker has reported its settings."""
    finished = status.get("last_cycle_finished_at")
    started = status.get("started_at")
    if status.get("last_cycle_started_at") and not finished:
        return None  # a cycle is running
    try:
        interval = int(((published or {}).get("values") or {})["CHECK_INTERVAL_SECONDS"]["value"])
    except KeyError, TypeError, ValueError:
        return None
    base = max((t for t in (finished, started) if t), key=from_iso, default=None)
    if base is None:
        return None
    return to_iso(from_iso(base) + timedelta(seconds=interval))


_SETTINGS_SQL = "SELECT settings_json FROM worker_status WHERE id = 1"


def settings(conn: sqlite3.Connection) -> dict[str, Any] | None:
    """Effective settings published by the worker (roadmap D52); None until it reports."""
    row = conn.execute(_SETTINGS_SQL).fetchone()
    if row is None or row["settings_json"] is None:
        return None
    try:
        data = json.loads(row["settings_json"])
    except ValueError:
        return None
    return data if isinstance(data, dict) and isinstance(data.get("values"), dict) else None


# -- endpoint page (Phase 5, D25) -----------------------------------------------------------

_ENDPOINT_SQL = """
SELECT id, host, port, connect_ip, enabled, created_at FROM endpoints WHERE id = ?
"""

_CHECKS_SQL = """
SELECT id, checked_at, trigger, ok, error, connected_ip, duration_ms, not_after_utc,
       fingerprint_sha256, trust_status
FROM checks WHERE endpoint_id = ? AND id < ? ORDER BY id DESC LIMIT ?
"""

_CHECK_SQL = """
SELECT id, endpoint_id, checked_at, trigger, ok, error, connected_ip, resolved_ips_json,
       duration_ms, not_before_utc, not_after_utc, subject, issuer, serial_hex,
       fingerprint_sha256, trust_status, details_json
FROM checks WHERE id = ? AND endpoint_id = ?
"""

_LATEST_CHECK_SQL = "SELECT max(id) FROM checks WHERE endpoint_id = ?"

_CHAIN_SQL = """
SELECT cc.position, c.fingerprint_sha256, c.subject, c.issuer, c.not_after_utc
FROM check_certificates cc JOIN certificates c USING (fingerprint_sha256)
WHERE cc.check_id = ? AND cc.kind = ? ORDER BY cc.position
"""

_CHAIN_DER_SQL = """
SELECT c.fingerprint_sha256, c.der
FROM check_certificates cc JOIN certificates c USING (fingerprint_sha256)
WHERE cc.check_id = ? AND cc.kind = ? ORDER BY cc.position
"""

_CHAIN_P7B_SQL = """
SELECT b.p7b FROM check_chains ch JOIN chain_bundles b USING (chain_sha256)
WHERE ch.check_id = ? AND ch.kind = ?
"""

# A certificate is served only for a check of the endpoint in the URL.
_CERT_DER_SQL = """
SELECT c.der FROM check_certificates cc
JOIN certificates c USING (fingerprint_sha256)
JOIN checks k ON k.id = cc.check_id
WHERE cc.check_id = ? AND k.endpoint_id = ? AND cc.fingerprint_sha256 = ?
LIMIT 1
"""

_CUSTOM_CA_SQL = """
SELECT position, fingerprint_sha256, subject, issuer, not_after_utc, added_at
FROM endpoint_cas WHERE endpoint_id = ? ORDER BY position
"""

_CUSTOM_CA_DER_SQL = """
SELECT position, der FROM endpoint_cas WHERE endpoint_id = ? AND fingerprint_sha256 = ?
"""

CHAIN_KINDS = ("presented", "verified")
MAX_HISTORY_LIMIT = 200


def endpoint(conn: sqlite3.Connection, endpoint_id: int) -> dict[str, Any] | None:
    row = conn.execute(_ENDPOINT_SQL, (endpoint_id,)).fetchone()
    if row is None:
        return None
    result = dict(row)
    result["enabled"] = bool(result["enabled"])
    result["latest_check_id"] = conn.execute(_LATEST_CHECK_SQL, (endpoint_id,)).fetchone()[0]
    result["custom_ca"] = [dict(r) for r in conn.execute(_CUSTOM_CA_SQL, (endpoint_id,))]
    return result


def custom_ca_der(conn: sqlite3.Connection, endpoint_id: int, fingerprint: str) -> bytes | None:
    row = conn.execute(_CUSTOM_CA_DER_SQL, (endpoint_id, fingerprint)).fetchone()
    return bytes(row["der"]) if row else None


def checks(
    conn: sqlite3.Connection, endpoint_id: int, now: datetime, *, limit: int, before: int | None
) -> list[dict[str, Any]]:
    """History, newest first; `before` is the id of the last check already shown."""
    rows = conn.execute(_CHECKS_SQL, (endpoint_id, before or 2**63 - 1, limit)).fetchall()
    result = []
    for r in rows:
        item = dict(r)
        item["ok"] = bool(item["ok"])
        item["error"] = mask_secrets(item["error"]) if item["error"] else None
        not_after = item["not_after_utc"]
        item["days_left"] = days_left(from_iso(not_after), now) if not_after else None
        result.append(item)
    return result


def check_detail(
    conn: sqlite3.Connection, endpoint_id: int, check_id: int, now: datetime
) -> dict[str, Any] | None:
    row = conn.execute(_CHECK_SQL, (check_id, endpoint_id)).fetchone()
    if row is None:
        return None
    item = dict(row)
    item["ok"] = bool(item["ok"])
    item["error"] = mask_secrets(item["error"]) if item["error"] else None
    item["resolved_ips"] = _json_list(item.pop("resolved_ips_json"))
    details = item.pop("details_json")
    item["details"] = json.loads(details) if details else None
    not_after = item["not_after_utc"]
    item["days_left"] = days_left(from_iso(not_after), now) if not_after else None
    item["chains"] = {
        kind: [dict(c) for c in conn.execute(_CHAIN_SQL, (check_id, kind)).fetchall()]
        for kind in CHAIN_KINDS
    }
    return item


def chain_der(conn: sqlite3.Connection, check_id: int, kind: str) -> list[tuple[str, bytes]]:
    return [
        (r["fingerprint_sha256"], bytes(r["der"]))
        for r in conn.execute(_CHAIN_DER_SQL, (check_id, kind))
    ]


def chain_p7b(conn: sqlite3.Connection, check_id: int, kind: str) -> bytes | None:
    row = conn.execute(_CHAIN_P7B_SQL, (check_id, kind)).fetchone()
    return bytes(row["p7b"]) if row else None


def certificate_der(
    conn: sqlite3.Connection, endpoint_id: int, check_id: int, fingerprint: str
) -> bytes | None:
    row = conn.execute(_CERT_DER_SQL, (check_id, endpoint_id, fingerprint)).fetchone()
    return bytes(row["der"]) if row else None


def export_rows(conn: sqlite3.Connection) -> list[tuple[str, int, str | None]]:
    """All endpoints (enabled or not) in id order, for the CSV export."""
    return [(r["host"], r["port"], r["connect_ip"]) for r in conn.execute(_EXPORT_SQL)]


def alert_counts(conn: sqlite3.Connection) -> dict[str, int]:
    """Alert emails by delivery status (pending, sent, failed) for /metrics."""
    return {r["status"]: r["n"] for r in conn.execute(_ALERT_COUNTS_SQL)}
