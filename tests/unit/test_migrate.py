import os
import sqlite3
from pathlib import Path

import pytest

from tlsight.common.db import connect_ro, connect_rw
from tlsight.worker.migrate import (
    BACKUPS_KEPT,
    Migration,
    MigrationError,
    load_migrations,
    migrate,
)

NOW = "2026-12-08T00:00:00Z"
TABLES = {
    "endpoints",
    "checks",
    "alert_state",
    "alerts_sent",
    "worker_status",
    "schema_migrations",
    "certificates",
    "chain_bundles",
    "check_chains",
    "check_certificates",
    "endpoint_cas",
    "ui_settings",
}
LATEST = len(load_migrations())
NEXT = LATEST + 1


@pytest.fixture
def db_path(tmp_path):
    return str(tmp_path / "app.db")


def _tables(path):
    with connect_ro(path) as conn:
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
    return {r[0] for r in rows}


def _add_endpoint(path, host="example.test", port=443, connect_ip=None):
    with connect_rw(path) as conn:
        cur = conn.execute(
            "INSERT INTO endpoints (host, port, connect_ip, created_at, updated_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (host, port, connect_ip, NOW, NOW),
        )
        return cur.lastrowid


def test_empty_db_to_latest(db_path):
    assert migrate(db_path) == LATEST == 5
    assert _tables(db_path) == TABLES
    with connect_ro(db_path) as conn:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "delete"
        rows = conn.execute("SELECT version, name FROM schema_migrations ORDER BY version")
        assert [tuple(r) for r in rows] == [
            (1, "initial"),
            (2, "certificates"),
            (3, "endpoint_cas"),
            (4, "email_alerts"),
            (5, "settings"),
        ]


def test_upgrade_from_001_keeps_data_and_backs_up(db_path, tmp_path):
    """The real host runs 001 with data (D46): 002 is applied after a backup."""
    migrate(db_path, load_migrations()[:1])
    endpoint_id = _add_endpoint(db_path)

    assert migrate(db_path) == LATEST

    with connect_ro(db_path) as conn:
        assert conn.execute("SELECT id FROM endpoints").fetchone()[0] == endpoint_id
    assert len(list((tmp_path / "backups").glob("app-*-v001.db"))) == 1


def test_rerun_is_noop_and_makes_no_backup(db_path, tmp_path):
    migrate(db_path)
    migrate(db_path)

    assert not (tmp_path / "backups").exists()


def test_new_migration_keeps_data_and_backs_up(db_path, tmp_path):
    migrate(db_path)
    endpoint_id = _add_endpoint(db_path)
    extra = Migration(NEXT, "add_note", "ALTER TABLE endpoints ADD COLUMN note TEXT NULL;")

    assert migrate(db_path, [*load_migrations(), extra]) == NEXT

    with connect_ro(db_path) as conn:
        row = conn.execute("SELECT id, host, note FROM endpoints").fetchone()
    assert tuple(row) == (endpoint_id, "example.test", None)
    backups = list((tmp_path / "backups").glob(f"app-*-v{LATEST:03d}.db"))
    assert len(backups) == 1
    with sqlite3.connect(backups[0]) as conn:
        assert conn.execute("SELECT count(*) FROM endpoints").fetchone()[0] == 1
    conn.close()


def test_backups_are_rotated(db_path, tmp_path):
    migrate(db_path)
    migrations = load_migrations()
    for version in range(NEXT, NEXT + BACKUPS_KEPT + 2):
        migrations.append(
            Migration(version, f"t{version}", f"CREATE TABLE t{version} (id INTEGER);")
        )
        migrate(db_path, migrations)

    copies = list((tmp_path / "backups").glob("app-*.db"))
    assert len(copies) == BACKUPS_KEPT
    newest = max(copies, key=lambda p: p.stat().st_mtime_ns)
    assert f"-v{version - 1:03d}" in newest.name


def test_failed_migration_is_rolled_back(db_path):
    migrate(db_path)
    bad = Migration(NEXT, "bad", "CREATE TABLE t2 (id INTEGER);\nINSERT INTO nope VALUES (1);")

    with pytest.raises(sqlite3.OperationalError):
        migrate(db_path, [*load_migrations(), bad])

    assert "t2" not in _tables(db_path)
    with connect_ro(db_path) as conn:
        assert conn.execute("SELECT max(version) FROM schema_migrations").fetchone()[0] == LATEST


def test_changed_applied_migration_is_refused(db_path):
    migrate(db_path)
    first = load_migrations()[0]
    edited = Migration(1, first.name, first.sql + "\n-- edited\n")

    with pytest.raises(MigrationError, match="changed after it was applied"):
        migrate(db_path, [edited])


def test_db_newer_than_code_is_refused(db_path):
    future = Migration(NEXT, "future", "CREATE TABLE f (id INTEGER);")
    migrate(db_path, [*load_migrations(), future])

    with pytest.raises(MigrationError, match="newer than the code"):
        migrate(db_path)


def test_legacy_db_is_refused(db_path):
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT)")
    conn.execute("CREATE TABLE endpoints (id INTEGER PRIMARY KEY)")
    conn.commit()
    conn.close()

    with pytest.raises(MigrationError, match=r"legacy v0\.1\.x database"):
        migrate(db_path)


def test_unknown_db_is_refused(db_path):
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE something (id INTEGER)")
    conn.commit()
    conn.close()

    with pytest.raises(MigrationError, match="unknown database"):
        migrate(db_path)


def test_wal_db_is_switched_to_delete(db_path):
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA journal_mode = WAL")
    conn.close()

    migrate(db_path)

    assert not Path(db_path + "-wal").exists()
    with connect_ro(db_path) as conn:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "delete"


@pytest.mark.parametrize("name", ["1_x.sql", "001-initial.sql", "001_Initial.sql"])
def test_bad_file_names(tmp_path, name):
    (tmp_path / name).write_text("SELECT 1;")

    with pytest.raises(MigrationError, match="bad migration file name"):
        load_migrations(tmp_path)


def test_gaps_are_refused(tmp_path):
    (tmp_path / "001_a.sql").write_text("SELECT 1;")
    (tmp_path / "003_c.sql").write_text("SELECT 1;")

    with pytest.raises(MigrationError, match="without gaps"):
        load_migrations(tmp_path)


@pytest.mark.skipif(os.getuid() == 0, reason="root ignores directory permissions")
def test_web_reads_from_read_only_directory(tmp_path):
    """DELETE journal: a read-only mount needs no -wal/-shm files (architecture §8)."""
    data = tmp_path / "data"
    data.mkdir()
    path = str(data / "app.db")
    migrate(path)
    _add_endpoint(path)
    data.chmod(0o555)
    try:
        with connect_ro(path) as conn:
            assert conn.execute("SELECT count(*) FROM endpoints").fetchone()[0] == 1
    finally:
        data.chmod(0o755)


# --- schema rules -------------------------------------------------------------------------


def test_unique_target_including_null_connect_ip(db_path):
    migrate(db_path)
    _add_endpoint(db_path)
    _add_endpoint(db_path, connect_ip="192.0.2.1")
    _add_endpoint(db_path, port=8443)

    with pytest.raises(sqlite3.IntegrityError, match="UNIQUE"):
        _add_endpoint(db_path)
    with pytest.raises(sqlite3.IntegrityError, match="UNIQUE"):
        _add_endpoint(db_path, connect_ip="192.0.2.1")


@pytest.mark.parametrize(
    ("host", "port", "connect_ip"),
    [("Example.test", 443, None), ("", 443, None), ("a.test", 0, None), ("a.test", 443, "")],
)
def test_endpoint_checks(db_path, host, port, connect_ip):
    migrate(db_path)

    with pytest.raises(sqlite3.IntegrityError, match="CHECK"):
        _add_endpoint(db_path, host, port, connect_ip)


def test_ids_are_not_reused(db_path):
    migrate(db_path)
    first = _add_endpoint(db_path)
    with connect_rw(db_path) as conn:
        conn.execute("DELETE FROM endpoints WHERE id = ?", (first,))

    assert _add_endpoint(db_path) == first + 1


def test_delete_cascades(db_path):
    migrate(db_path)
    endpoint_id = _add_endpoint(db_path)
    with connect_rw(db_path) as conn:
        conn.execute(
            "INSERT INTO checks (endpoint_id, checked_at, trigger, ok, error)"
            " VALUES (?, ?, 'manual', 0, 'DNS lookup failed')",
            (endpoint_id, NOW),
        )
        conn.execute(
            "INSERT INTO alert_state (endpoint_id, state, updated_at) VALUES (?, 'ok', ?)",
            (endpoint_id, NOW),
        )
        conn.execute(
            "INSERT INTO alerts_sent (endpoint_id, kind, subject, body, status, created_at)"
            " VALUES (?, 'expiring', 's', 'b', 'sent', ?)",
            (endpoint_id, NOW),
        )

    with connect_rw(db_path) as conn:
        conn.execute("DELETE FROM endpoints WHERE id = ?", (endpoint_id,))
        counts = [
            conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0]  # noqa: S608 - constant table names in a test
            for table in ("checks", "alert_state", "alerts_sent")
        ]
    assert counts == [0, 0, 0]


@pytest.mark.parametrize(("ok", "error"), [(1, "boom"), (0, None)])
def test_check_ok_and_error_are_consistent(db_path, ok, error):
    migrate(db_path)
    endpoint_id = _add_endpoint(db_path)

    with pytest.raises(sqlite3.IntegrityError, match="CHECK"), connect_rw(db_path) as conn:
        conn.execute(
            "INSERT INTO checks (endpoint_id, checked_at, trigger, ok, error)"
            " VALUES (?, ?, 'scheduled', ?, ?)",
            (endpoint_id, NOW, ok, error),
        )
