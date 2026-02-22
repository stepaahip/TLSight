import os
import sqlite3
from datetime import datetime, timezone


def get_db_path() -> str:
    return os.getenv("DB_PATH", "app.db")


def get_conn() -> sqlite3.Connection:
    """
    Важливо для 2 контейнерів (web + scheduler):
    - timeout: скільки чекати, якщо база зайнята
    - WAL: дозволяє читати під час запису
    - busy_timeout: скільки мс чекати lock, перш ніж падати з "database is locked"
    """
    conn = sqlite3.connect(get_db_path(), timeout=10)
    conn.row_factory = sqlite3.Row

    # PRAGMA краще виконувати на кожному конекті (простий варіант)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA busy_timeout=10000;")  # 10 секунд

    return conn


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def init_db() -> None:
    with get_conn() as conn:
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
                FOREIGN KEY(endpoint_id) REFERENCES endpoints(id)
            )
            """
        )