"""Worker database access. Constant SQL statements with parameters only (CLAUDE.md)."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import dataclass

from tlsight.common.clock import to_iso
from tlsight.worker.alerts import AlertEvent, AlertState
from tlsight.worker.checker import CheckResult
from tlsight.worker.x509 import ChainCert, details, pkcs7


@dataclass(frozen=True, slots=True)
class Endpoint:
    id: int
    host: str
    port: int
    connect_ip: str | None
    enabled: bool


def _endpoint(row: sqlite3.Row) -> Endpoint:
    # sqlite3.Row is indexed by column name (connections use row_factory=sqlite3.Row).
    endpoint_id, host, port = row["id"], row["host"], row["port"]  # NOSONAR
    connect_ip, enabled = row["connect_ip"], row["enabled"]  # NOSONAR
    return Endpoint(endpoint_id, host, port, connect_ip, bool(enabled))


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
    verified = r.trust.verified_chain if r.trust else ()
    info = None
    if r.leaf_der is not None:
        info = details(r.leaf_der, r.presented_chain, verified)
        info["trust"] = (
            {"status": r.trust.status, "reason": r.trust.reason, "custom_ca": r.trust.custom_ca}
            if r.trust
            else None
        )
    cur = conn.execute(
        "INSERT INTO checks (endpoint_id, checked_at, trigger, ok, error, connected_ip,"
        " resolved_ips_json, duration_ms, not_before_utc, not_after_utc, subject, issuer,"
        " serial_hex, fingerprint_sha256, san_dns_json, trust_status, details_json)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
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
            r.trust.status if r.trust else None,
            json.dumps(info, separators=(",", ":")) if info is not None else None,
        ),
    )
    check_id = int(cur.lastrowid)
    for kind, chain in (("presented", r.presented_chain), ("verified", verified)):
        if chain:
            _store_chain(conn, check_id, kind, chain, checked_at)
    return check_id


def _store_chain(
    conn: sqlite3.Connection, check_id: int, kind: str, chain: tuple[ChainCert, ...], now: str
) -> None:
    """Certificates deduplicated by fingerprint, one PKCS#7 per distinct chain."""
    for position, cert in enumerate(chain):
        conn.execute(
            "INSERT OR IGNORE INTO certificates"
            " (fingerprint_sha256, der, subject, issuer, not_after_utc, first_seen_at)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (
                cert.fingerprint_sha256,
                cert.der,
                cert.subject,
                cert.issuer,
                to_iso(cert.not_after_utc),
                now,
            ),
        )
        conn.execute(
            "INSERT INTO check_certificates (check_id, kind, position, fingerprint_sha256)"
            " VALUES (?, ?, ?, ?)",
            (check_id, kind, position, cert.fingerprint_sha256),
        )
    chain_id = hashlib.sha256("".join(c.fingerprint_sha256 for c in chain).encode()).hexdigest()
    exists = conn.execute(
        "SELECT 1 FROM chain_bundles WHERE chain_sha256 = ?", (chain_id,)
    ).fetchone()
    if exists is None:
        conn.execute(
            "INSERT INTO chain_bundles (chain_sha256, p7b) VALUES (?, ?)", (chain_id, pkcs7(chain))
        )
    conn.execute(
        "INSERT INTO check_chains (check_id, kind, chain_sha256) VALUES (?, ?, ?)",
        (check_id, kind, chain_id),
    )


def delete_checks_before(conn: sqlite3.Connection, cutoff: str) -> int:
    """Retention (CHECK_RETENTION_DAYS): old checks, then unused certificates and chains.

    The latest check of every endpoint is kept whatever its age, so the table never loses
    an endpoint's current state.
    """
    deleted = conn.execute(
        "DELETE FROM checks WHERE checked_at < ?"
        " AND id NOT IN (SELECT max(id) FROM checks GROUP BY endpoint_id)",
        (cutoff,),
    ).rowcount
    conn.execute(
        "DELETE FROM chain_bundles WHERE chain_sha256 NOT IN"
        " (SELECT chain_sha256 FROM check_chains)"
    )
    conn.execute(
        "DELETE FROM certificates WHERE fingerprint_sha256 NOT IN"
        " (SELECT fingerprint_sha256 FROM check_certificates)"
    )
    return deleted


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
    created_at: str


def pending_alerts(conn: sqlite3.Connection, limit: int = 50) -> list[PendingAlert]:
    rows = conn.execute(
        "SELECT id, endpoint_id, kind, subject, body, attempts, created_at FROM alerts_sent"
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


def record_start(
    conn: sqlite3.Connection,
    now: str,
    version: str,
    commit: str | None,
    email_alerts: bool | None = None,
) -> None:
    conn.execute(
        "INSERT INTO worker_status (id, started_at, heartbeat_at, version, commit_sha,"
        " email_alerts) VALUES (1, ?, ?, ?, ?, ?) ON CONFLICT (id) DO UPDATE SET"
        " started_at = excluded.started_at, heartbeat_at = excluded.heartbeat_at,"
        " version = excluded.version, commit_sha = excluded.commit_sha,"
        " email_alerts = excluded.email_alerts",
        (now, now, version, commit, None if email_alerts is None else int(email_alerts)),
    )


def record_settings(conn: sqlite3.Connection, settings_json: str, email_alerts: bool) -> None:
    """Effective settings for the Settings page and the email state."""
    conn.execute(
        "UPDATE worker_status SET settings_json = ?, email_alerts = ? WHERE id = 1",
        (settings_json, int(email_alerts)),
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


# -- endpoints (request files) ---------------------------------------------------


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
    """Insert an endpoint. Returns (id, created); a duplicate returns the existing id.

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


def set_endpoint_connect_ip(
    conn: sqlite3.Connection, endpoint_id: int, connect_ip: str | None, now: str
) -> bool:
    cur = conn.execute(
        "UPDATE endpoints SET connect_ip = ?, updated_at = ? WHERE id = ?",
        (connect_ip, now, endpoint_id),
    )
    return cur.rowcount == 1


def delete_endpoint(conn: sqlite3.Connection, endpoint_id: int) -> bool:
    """Hard delete; checks, alert state and sent alerts go with it (ON DELETE CASCADE)."""
    cur = conn.execute("DELETE FROM endpoints WHERE id = ?", (endpoint_id,))
    return cur.rowcount == 1


def count_endpoints(conn: sqlite3.Connection) -> int:
    return int(conn.execute("SELECT count(*) FROM endpoints").fetchone()[0])


def next_unchecked_endpoint(conn: sqlite3.Connection) -> Endpoint | None:
    """The oldest enabled endpoint without any check (imported rows)."""
    row = conn.execute(
        "SELECT id, host, port, connect_ip, enabled FROM endpoints e"
        " WHERE enabled = 1 AND NOT EXISTS (SELECT 1 FROM checks c WHERE c.endpoint_id = e.id)"
        " ORDER BY id LIMIT 1"
    ).fetchone()
    return _endpoint(row) if row else None


# -- custom CA per endpoint -----------------------------------------------------------


def set_endpoint_cas(
    conn: sqlite3.Connection, endpoint_id: int, certs: tuple[ChainCert, ...], now: str
) -> None:
    """Replace the endpoint's custom CA certificates."""
    conn.execute("DELETE FROM endpoint_cas WHERE endpoint_id = ?", (endpoint_id,))
    for position, cert in enumerate(certs):
        conn.execute(
            "INSERT INTO endpoint_cas (endpoint_id, position, fingerprint_sha256, der, subject,"
            " issuer, not_after_utc, added_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                endpoint_id,
                position,
                cert.fingerprint_sha256,
                cert.der,
                cert.subject,
                cert.issuer,
                to_iso(cert.not_after_utc),
                now,
            ),
        )


def clear_endpoint_cas(conn: sqlite3.Connection, endpoint_id: int) -> int:
    return conn.execute("DELETE FROM endpoint_cas WHERE endpoint_id = ?", (endpoint_id,)).rowcount


def endpoint_ca_der(conn: sqlite3.Connection, endpoint_id: int) -> bytes | None:
    """Concatenated DER of the custom CAs (ssl `cadata`), or None to use the system store."""
    rows = conn.execute(
        "SELECT der FROM endpoint_cas WHERE endpoint_id = ? ORDER BY position", (endpoint_id,)
    ).fetchall()
    return b"".join(bytes(r["der"]) for r in rows) if rows else None
