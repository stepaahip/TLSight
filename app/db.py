import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime

DB_PATH = os.getenv("DB_PATH", "/data/app.db")


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


@contextmanager
def get_conn() -> Iterator[sqlite3.Connection]:
    """Connection for one unit of work: commit on success, roll back on error, always close.

    (sqlite3's own context manager only commits; it never closes the connection.)
    """
    conn = sqlite3.connect(DB_PATH, timeout=10, check_same_thread=False)
    try:
        conn.row_factory = sqlite3.Row

        # Needed for concurrent reads and writes
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA busy_timeout=3000;")  # wait up to 3 s while the DB is busy
        with conn:  # transaction: commit or roll back
            yield conn
    finally:
        conn.close()


def init_db() -> None:
    with get_conn() as conn:
        # endpoints
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS endpoints (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              host TEXT NOT NULL,
              port INTEGER NOT NULL DEFAULT 443,
              connect_ip TEXT,
              enabled INTEGER NOT NULL DEFAULT 1,
              created_at TEXT NOT NULL
            )
            """
        )

        # checks
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS checks (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              endpoint_id INTEGER NOT NULL,
              checked_at TEXT NOT NULL,
              days_left INTEGER,
              expiry_utc TEXT,
              issuer TEXT,
              subject TEXT,
              serial_number TEXT,
              san TEXT,
              error TEXT,
              FOREIGN KEY(endpoint_id) REFERENCES endpoints(id) ON DELETE CASCADE
            )
            """
        )

        # settings: key/value
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS settings (
              key TEXT PRIMARY KEY,
              value TEXT NOT NULL,
              updated_at TEXT NOT NULL
            )
            """
        )

        # alerts: history of sent emails
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS alerts (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              endpoint_id INTEGER NOT NULL,
              kind TEXT NOT NULL,              -- expiring_30 / expired / recovered
              sent_at TEXT NOT NULL,           -- UTC ISO
              cert_expiry_utc TEXT,            -- deduplicate per certificate
              days_left INTEGER,
              message TEXT,
              FOREIGN KEY(endpoint_id) REFERENCES endpoints(id) ON DELETE CASCADE
            )
            """
        )

        # indexes to fetch the latest rows fast
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_checks_endpoint_time"
            " ON checks(endpoint_id, checked_at);"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_alerts_endpoint_time ON alerts(endpoint_id, sent_at);"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_alerts_endpoint_kind_exp"
            " ON alerts(endpoint_id, kind, cert_expiry_utc);"
        )


def set_setting(key: str, value: str) -> None:
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO settings(key, value, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET
              value = excluded.value,
              updated_at = excluded.updated_at
            """,
            (key, value, utc_now_iso()),
        )


def get_setting(key: str) -> str | None:
    with get_conn() as conn:
        row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else None
