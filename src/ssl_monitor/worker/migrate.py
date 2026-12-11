"""Schema migrations, run by the worker only, before anything else touches the database.

- Migrations are `NNN_name.sql` files, numbered 1, 2, 3 ... without gaps.
- `schema_migrations` records version, name, SHA-256 of the file and time. A changed applied
  file is an error: applied migrations are never edited (CLAUDE.md).
- Before pending migrations are applied to a database that already has a schema, a backup is
  written with the SQLite backup API to `<db dir>/backups/` (the last 5 are kept).
- Each migration runs in one transaction together with its `schema_migrations` row.
- Journal mode is set to DELETE: web reads through a read-only mount, where WAL cannot work
  (architecture §8).
- A legacy v0.1.x database (tables `settings`/`alerts`) or an unknown one is refused (D8).
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import sqlite3
from dataclasses import dataclass
from importlib import resources
from importlib.resources.abc import Traversable
from pathlib import Path

from ssl_monitor.common.clock import to_iso, utc_now

log = logging.getLogger(__name__)

BACKUPS_KEPT = 5
_FILE_RE = re.compile(r"^(?P<version>\d{3})_(?P<name>[a-z0-9_]+)\.sql$")
LEGACY_TABLES = frozenset({"settings", "alerts"})


class MigrationError(RuntimeError):
    """The database cannot be migrated safely; the worker must not start."""


@dataclass(frozen=True, slots=True)
class Migration:
    version: int
    name: str
    sql: str

    @property
    def checksum(self) -> str:
        return hashlib.sha256(self.sql.encode()).hexdigest()


def load_migrations(source: Traversable | Path | None = None) -> list[Migration]:
    source = source or resources.files("ssl_monitor.worker.migrations")
    migrations = []
    for entry in source.iterdir():
        if not entry.name.endswith(".sql"):
            continue
        match = _FILE_RE.match(entry.name)
        if not match:
            raise MigrationError(f"bad migration file name: {entry.name} (expected NNN_name.sql)")
        migrations.append(
            Migration(int(match["version"]), match["name"], entry.read_text(encoding="utf-8"))
        )
    migrations.sort(key=lambda m: m.version)
    expected = list(range(1, len(migrations) + 1))
    if [m.version for m in migrations] != expected:
        found = ", ".join(f"{m.version:03d}" for m in migrations)
        raise MigrationError(f"migrations must be numbered 001.. without gaps, found: {found}")
    return migrations


def _statements(sql: str) -> list[str]:
    """Split a script into complete statements (handles ';' inside strings and triggers)."""
    statements, buffer = [], ""
    for line in sql.splitlines(keepends=True):
        buffer += line
        if sqlite3.complete_statement(buffer):
            statement = buffer.strip()
            if statement.strip(";").strip():
                statements.append(statement)
            buffer = ""
    if buffer.strip() and not all(
        ln.strip().startswith("--") or not ln.strip() for ln in buffer.splitlines()
    ):
        raise MigrationError("migration ends with an incomplete statement")
    return statements


def _tables(conn: sqlite3.Connection) -> set[str]:
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
    ).fetchall()
    return {row[0] for row in rows}


def _applied(conn: sqlite3.Connection) -> dict[int, tuple[str, str]]:
    rows = conn.execute("SELECT version, name, checksum FROM schema_migrations").fetchall()
    return {row[0]: (row[1], row[2]) for row in rows}


def backup(db_path: str, label: str) -> Path:
    """Copy the database with the SQLite backup API.

    Automatic copies (before migrations and restores) keep the last BACKUPS_KEPT; manual
    copies (`label == "manual"`, `python -m ssl_monitor.worker backup`) are never deleted.
    """
    backup_dir = Path(db_path).parent / "backups"
    backup_dir.mkdir(mode=0o750, exist_ok=True)
    stamp = to_iso(utc_now()).replace(":", "").replace("-", "")
    target = backup_dir / f"{Path(db_path).stem}-{stamp}-{label}.db"
    counter = 1
    while target.exists():  # several migrations within one second never overwrite a copy
        target = backup_dir / f"{Path(db_path).stem}-{stamp}-{label}-{counter}.db"
        counter += 1
    source = sqlite3.connect(db_path)
    dest = sqlite3.connect(target)
    try:
        source.backup(dest)
    finally:
        dest.close()
        source.close()
    os.chmod(target, 0o640)
    copies = sorted(
        (p for p in backup_dir.glob(f"{Path(db_path).stem}-*.db") if "-manual" not in p.name),
        key=lambda p: (p.stat().st_mtime_ns, p.name),
    )
    for old in copies[:-BACKUPS_KEPT]:
        old.unlink()
    return target


def schema_version(db_path: str) -> int:
    """Highest applied migration of a database file; MigrationError if it is not ours."""
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    except sqlite3.Error as exc:
        raise MigrationError(f"{db_path}: cannot open: {exc}") from None
    try:
        if conn.execute("PRAGMA quick_check").fetchone()[0] != "ok":
            raise MigrationError(f"{db_path}: the database is damaged (quick_check failed)")
        if "schema_migrations" not in _tables(conn):
            raise MigrationError(f"{db_path}: not an ssl-expiry-monitor database")
        return conn.execute("SELECT coalesce(max(version), 0) FROM schema_migrations").fetchone()[0]
    except sqlite3.DatabaseError as exc:
        raise MigrationError(f"{db_path}: not a SQLite database ({exc})") from None
    finally:
        conn.close()


def restore(db_path: str, source: str) -> Path:
    """Replace the database content with `source` (SQLite backup API, the file and its
    owner stay). The current database is copied first; returns that copy. The worker must be
    stopped; a newer schema than this code knows is refused, an older one is migrated at the
    next start."""
    version = schema_version(source)
    migrations = load_migrations()
    latest = migrations[-1].version if migrations else 0
    if version > latest:
        raise MigrationError(
            f"{source} has schema {version:03d}, newer than this version knows ({latest:03d})"
        )
    safety = backup(db_path, "pre-restore")
    src = sqlite3.connect(f"file:{source}?mode=ro", uri=True)
    dest = sqlite3.connect(db_path)
    try:
        src.backup(dest)
    finally:
        dest.close()
        src.close()
    return safety


def migrate(db_path: str, migrations: list[Migration] | None = None) -> int:
    """Bring the database to the latest schema. Returns the schema version."""
    migrations = load_migrations() if migrations is None else migrations
    latest = migrations[-1].version if migrations else 0

    conn = sqlite3.connect(db_path, isolation_level=None)  # explicit transactions below
    try:
        mode = conn.execute("PRAGMA journal_mode = DELETE").fetchone()[0]
        if mode.lower() != "delete":
            raise MigrationError(f"cannot switch journal mode to DELETE (got {mode})")
        conn.execute("PRAGMA foreign_keys = ON")

        tables = _tables(conn)
        if tables & LEGACY_TABLES:
            raise MigrationError(
                f"{db_path} is a legacy v0.1.x database (tables: "
                f"{', '.join(sorted(tables & LEGACY_TABLES))}); it is not migrated (roadmap D8). "
                "Start with an empty data volume."
            )
        if tables and "schema_migrations" not in tables:
            raise MigrationError(
                f"{db_path} has tables but no schema_migrations: unknown database, refused"
            )

        conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations ("
            " version INTEGER PRIMARY KEY, name TEXT NOT NULL,"
            " checksum TEXT NOT NULL, applied_at TEXT NOT NULL)"
        )
        applied = _applied(conn)
        known = {m.version: m for m in migrations}
        for version, (name, checksum) in sorted(applied.items()):
            migration = known.get(version)
            if migration is None:
                raise MigrationError(
                    f"database has migration {version:03d}_{name}, unknown to this version "
                    f"(latest {latest:03d}): the database is newer than the code"
                )
            if migration.checksum != checksum:
                raise MigrationError(
                    f"migration {version:03d}_{name} was changed after it was applied; "
                    "add a new migration instead"
                )

        pending = [m for m in migrations if m.version not in applied]
        if not pending:
            log.info("event=migrations_up_to_date version=%s", latest)
            return latest

        current = max(applied, default=0)
        if applied:
            path = backup(db_path, f"v{current:03d}")
            log.info("event=db_backup path=%s", path)

        for migration in pending:
            conn.execute("BEGIN IMMEDIATE")
            try:
                for statement in _statements(migration.sql):
                    conn.execute(statement)
                conn.execute(
                    "INSERT INTO schema_migrations (version, name, checksum, applied_at)"
                    " VALUES (?, ?, ?, ?)",
                    (migration.version, migration.name, migration.checksum, to_iso(utc_now())),
                )
                problems = conn.execute("PRAGMA foreign_key_check").fetchall()
                if problems:
                    raise MigrationError(f"foreign key violations after migration: {problems}")
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            log.info(
                "event=migration_applied version=%03d name=%s", migration.version, migration.name
            )
        return latest
    finally:
        conn.close()
