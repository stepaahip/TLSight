"""Worker database access. Constant SQL statements with parameters only (CLAUDE.md)."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass

from ssl_monitor.common.clock import to_iso
from ssl_monitor.worker.alerts import AlertEvent, AlertState
from ssl_monitor.worker.checker import CheckResult


@dataclass(frozen=True, slots=True)
class Endpoint:
    id: int
    host: str
    port: int
    connect_ip: str | None
    enabled: bool


def _endpoint(row: sqlite3.Row) -> Endpoint:
    return Endpoint(row["id"], row["host"], row["port"], row["connect_ip"], bool(row["enabled"]))


def enabled_endpoints(conn: sqlite3.Connection) -> list[Endpoint]:
    rows = conn.execute(
        "SELECT id, host, port, connect_ip, enabled FROM endpoints WHERE enabled = 1 ORDER BY id"
    ).fetchall()
    return [_endpoint(r) for r in rows]


def get_endpoint(conn: sqlite3.Connection, endpoint_id: int) -> Endpoint | None:
    row = conn.execute(
        "SELECT id, host, port, connect_ip, enabled FROM endpoints WHERE id = ?", (endpoint_id,)
    ).fetchone()
    return _endpoint(row) if row else None


def insert_check(
    conn: sqlite3.Connection, endpoint_id: int, checked_at: str, trigger: str, r: CheckResult
) -> int:
    leaf = r.leaf
    cur = conn.execute(
        "INSERT INTO checks (endpoint_id, checked_at, trigger, ok, error, connected_ip,"
        " resolved_ips_json, duration_ms, not_before_utc, not_after_utc, subject, issuer,"
        " serial_hex, fingerprint_sha256, san_dns_json)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            endpoint_id,
            checked_at,
            trigger,
            int(r.ok),
            r.error,
            r.connected_ip,
            json.dumps(list(r.resolved_ips)) if r.resolved_ips is not None else None,
            r.duration_ms,
            to_iso(leaf.not_before_utc) if leaf else None,
            to_iso(leaf.not_after_utc) if leaf else None,
            leaf.subject if leaf else None,
            leaf.issuer if leaf else None,
            leaf.serial_hex if leaf else None,
            leaf.fingerprint_sha256 if leaf else None,
            json.dumps(list(leaf.san_dns)) if leaf else None,
        ),
    )
    return int(cur.lastrowid)


def load_alert_state(conn: sqlite3.Connection, endpoint_id: int) -> AlertState | None:
    row = conn.execute(
        "SELECT state, threshold_days, expired_alerted, fingerprint_sha256, consecutive_failures"
        " FROM alert_state WHERE endpoint_id = ?",
        (endpoint_id,),
    ).fetchone()
    if row is None:
        return None
    return AlertState(
        state=row["state"],
        threshold_days=row["threshold_days"],
        expired_alerted=bool(row["expired_alerted"]),
        fingerprint_sha256=row["fingerprint_sha256"],
        consecutive_failures=row["consecutive_failures"],
    )


def save_alert_state(
    conn: sqlite3.Connection, endpoint_id: int, state: AlertState, now: str
) -> None:
    conn.execute(
        "INSERT INTO alert_state (endpoint_id, state, threshold_days, expired_alerted,"
        " fingerprint_sha256, consecutive_failures, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)"
        " ON CONFLICT (endpoint_id) DO UPDATE SET state = excluded.state,"
        " threshold_days = excluded.threshold_days, expired_alerted = excluded.expired_alerted,"
        " fingerprint_sha256 = excluded.fingerprint_sha256,"
        " consecutive_failures = excluded.consecutive_failures, updated_at = excluded.updated_at",
        (
            endpoint_id,
            state.state,
            state.threshold_days,
            int(state.expired_alerted),
            state.fingerprint_sha256,
            state.consecutive_failures,
            now,
        ),
    )


def queue_alert(
    conn: sqlite3.Connection,
    endpoint_id: int,
    event: AlertEvent,
    subject: str,
    body: str,
    now: str,
) -> int:
    cur = conn.execute(
        "INSERT INTO alerts_sent (endpoint_id, kind, threshold_days, fingerprint_sha256,"
        " subject, body, status, created_at) VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)",
        (
            endpoint_id,
            event.kind,
            event.threshold_days,
            event.fingerprint_sha256,
            subject,
            body,
            now,
        ),
    )
    return int(cur.lastrowid)


@dataclass(frozen=True, slots=True)
class PendingAlert:
    id: int
    endpoint_id: int
    kind: str
    subject: str
    body: str
    attempts: int


def pending_alerts(conn: sqlite3.Connection, limit: int = 50) -> list[PendingAlert]:
    rows = conn.execute(
        "SELECT id, endpoint_id, kind, subject, body, attempts FROM alerts_sent"
        " WHERE status = 'pending' ORDER BY id LIMIT ?",
        (limit,),
    ).fetchall()
    return [PendingAlert(*tuple(r)) for r in rows]


def mark_alert(
    conn: sqlite3.Connection,
    alert_id: int,
    *,
    status: str,
    attempts: int,
    last_error: str | None,
    sent_at: str | None,
) -> None:
    conn.execute(
        "UPDATE alerts_sent SET status = ?, attempts = ?, last_error = ?, sent_at = ? WHERE id = ?",
        (status, attempts, last_error, sent_at, alert_id),
    )


def record_start(conn: sqlite3.Connection, now: str, version: str, commit: str | None) -> None:
    conn.execute(
        "INSERT INTO worker_status (id, started_at, heartbeat_at, version, commit_sha)"
        " VALUES (1, ?, ?, ?, ?) ON CONFLICT (id) DO UPDATE SET started_at = excluded.started_at,"
        " heartbeat_at = excluded.heartbeat_at, version = excluded.version,"
        " commit_sha = excluded.commit_sha",
        (now, now, version, commit),
    )


def record_heartbeat(conn: sqlite3.Connection, now: str) -> None:
    conn.execute("UPDATE worker_status SET heartbeat_at = ? WHERE id = 1", (now,))


def record_cycle(
    conn: sqlite3.Connection, started: str, finished: str | None, checked: int | None
) -> None:
    conn.execute(
        "UPDATE worker_status SET last_cycle_started_at = ?, last_cycle_finished_at = ?,"
        " last_cycle_checked = ?, heartbeat_at = ? WHERE id = 1",
        (started, finished, checked, finished or started),
    )


# -- endpoints (request files, step 2e) ---------------------------------------------------


def find_endpoint(
    conn: sqlite3.Connection, host: str, port: int, connect_ip: str | None
) -> int | None:
    row = conn.execute(
        "SELECT id FROM endpoints WHERE host = ? AND port = ? AND ifnull(connect_ip, '') = ?",
        (host, port, connect_ip or ""),
    ).fetchone()
    return int(row["id"]) if row else None


def insert_endpoint(
    conn: sqlite3.Connection, host: str, port: int, connect_ip: str | None, now: str
) -> tuple[int, bool]:
    """Insert an endpoint. Returns (id, created); a duplicate returns the existing id (D26).

    The unique index is authoritative; the lookup first only avoids an IntegrityError.
    """
    existing = find_endpoint(conn, host, port, connect_ip)
    if existing is not None:
        return existing, False
    cur = conn.execute(
        "INSERT INTO endpoints (host, port, connect_ip, enabled, created_at, updated_at)"
        " VALUES (?, ?, ?, 1, ?, ?)",
        (host, port, connect_ip, now, now),
    )
    return int(cur.lastrowid), True


def set_endpoint_enabled(
    conn: sqlite3.Connection, endpoint_id: int, enabled: bool, now: str
) -> bool:
    cur = conn.execute(
        "UPDATE endpoints SET enabled = ?, updated_at = ? WHERE id = ?",
        (int(enabled), now, endpoint_id),
    )
    return cur.rowcount == 1


def delete_endpoint(conn: sqlite3.Connection, endpoint_id: int) -> bool:
    """Hard delete; checks, alert state and sent alerts go with it (ON DELETE CASCADE)."""
    cur = conn.execute("DELETE FROM endpoints WHERE id = ?", (endpoint_id,))
    return cur.rowcount == 1


def count_endpoints(conn: sqlite3.Connection) -> int:
    return int(conn.execute("SELECT count(*) FROM endpoints").fetchone()[0])


def next_unchecked_endpoint(conn: sqlite3.Connection) -> Endpoint | None:
    """The oldest enabled endpoint without any check (imported rows, roadmap D43)."""
    row = conn.execute(
        "SELECT id, host, port, connect_ip, enabled FROM endpoints e"
        " WHERE enabled = 1 AND NOT EXISTS (SELECT 1 FROM checks c WHERE c.endpoint_id = e.id)"
        " ORDER BY id LIMIT 1"
    ).fetchone()
    return _endpoint(row) if row else None
