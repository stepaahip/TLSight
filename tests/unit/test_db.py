import sqlite3

import pytest

from ssl_monitor.common.db import connect_ro, connect_rw


@pytest.fixture
def db_path(tmp_path):
    path = str(tmp_path / "app.db")
    with connect_rw(path) as conn:
        conn.execute("CREATE TABLE parent (id INTEGER PRIMARY KEY)")
        conn.execute(
            "CREATE TABLE child (id INTEGER PRIMARY KEY,"
            " parent_id INTEGER NOT NULL REFERENCES parent(id) ON DELETE CASCADE)"
        )
        conn.execute("INSERT INTO parent (id) VALUES (1)")
        conn.execute("INSERT INTO child (parent_id) VALUES (1)")
    return path


def test_rw_commits(db_path):
    with connect_rw(db_path) as conn:
        conn.execute("INSERT INTO parent (id) VALUES (2)")

    with connect_ro(db_path) as conn:
        assert conn.execute("SELECT count(*) FROM parent").fetchone()[0] == 2


def _insert_then_fail(db_path):
    with connect_rw(db_path) as conn:
        conn.execute("INSERT INTO parent (id) VALUES (3)")
        raise RuntimeError("boom")


def test_rw_rolls_back_on_error(db_path):
    with pytest.raises(RuntimeError):
        _insert_then_fail(db_path)

    with connect_ro(db_path) as conn:
        assert conn.execute("SELECT count(*) FROM parent WHERE id = 3").fetchone()[0] == 0


def test_rw_enforces_foreign_keys(db_path):
    with pytest.raises(sqlite3.IntegrityError), connect_rw(db_path) as conn:
        conn.execute("INSERT INTO child (parent_id) VALUES (99)")

    with connect_rw(db_path) as conn:
        conn.execute("DELETE FROM parent WHERE id = 1")
        assert conn.execute("SELECT count(*) FROM child").fetchone()[0] == 0


def test_ro_cannot_write(db_path):
    with connect_ro(db_path) as conn, pytest.raises(sqlite3.OperationalError):
        conn.execute("INSERT INTO parent (id) VALUES (5)")


def test_ro_does_not_create_missing_db(tmp_path):
    missing = tmp_path / "missing.db"

    with pytest.raises(sqlite3.OperationalError), connect_ro(str(missing)):
        pass
    assert not missing.exists()


def test_ro_rows_by_name(db_path):
    with connect_ro(db_path) as conn:
        row = conn.execute("SELECT id FROM parent").fetchone()

    assert row["id"] == 1


def test_connections_are_closed(db_path):
    with connect_rw(db_path) as conn:
        pass

    with pytest.raises(sqlite3.ProgrammingError):
        conn.execute("SELECT 1")
