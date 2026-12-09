"""SQLite connections. web: read-only; worker: read-write (the only writer, architecture §3).

Every connection is closed after its unit of work. SQL is always a constant statement with
parameters (CLAUDE.md security rules).
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

BUSY_TIMEOUT_MS = 2000  # architecture §8


def _configure(conn: sqlite3.Connection) -> None:
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 2000")


@contextmanager
def connect_ro(db_path: str) -> Iterator[sqlite3.Connection]:
    """Read-only connection (`mode=ro`): any write raises sqlite3.OperationalError.

    The file must exist; a missing DB is an error, never silently created by web.
    """
    uri = Path(db_path).absolute().as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=BUSY_TIMEOUT_MS / 1000, check_same_thread=False)
    try:
        _configure(conn)
        conn.execute("PRAGMA query_only = ON")
        yield conn
    finally:
        conn.close()


@contextmanager
def connect_rw(db_path: str) -> Iterator[sqlite3.Connection]:
    """Worker connection: one transaction, committed on success, rolled back on error."""
    conn = sqlite3.connect(db_path, timeout=BUSY_TIMEOUT_MS / 1000)
    try:
        _configure(conn)
        conn.execute("PRAGMA foreign_keys = ON")  # outside a transaction, so it takes effect
        with conn:
            yield conn
    finally:
        conn.close()
