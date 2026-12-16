import sqlite3
import threading
import time
from contextlib import closing

import pytest

from tlsight.common.config import WorkerConfig
from tlsight.common.db import connect_rw
from tlsight.worker import main as worker_main
from tlsight.worker import store
from tlsight.worker.main import Loop, suspend_aware_clock
from tlsight.worker.migrate import BACKUPS_KEPT, backup, migrate


class FakeWorker:
    def __init__(self, config):
        self.config = config
        self.cycles = 0
        self.deliveries = 0
        self.unchecked = 0  # how many calls of check_unchecked() still find work
        self.queued = 0  # how many calls of check_queued() still find work

    def delete_old_checks(self):
        self.retentions = getattr(self, "retentions", 0) + 1
        return 0

    def check_queued(self):
        if self.queued:
            self.queued -= 1
            return True
        return False

    def check_unchecked(self):
        if self.unchecked:
            self.unchecked -= 1
            return True
        return False

    def run_cycle(self, stop=None, between=None):
        self.cycles += 1
        self.between = between
        return 0

    def deliver_alerts(self):
        self.deliveries += 1
        return 0


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


@pytest.fixture
def db(tmp_path):
    path = str(tmp_path / "app.db")
    migrate(path)
    with connect_rw(path) as conn:
        store.record_start(conn, "2026-12-09T00:00:00Z", "0.2.0-dev", None)
    return path


def make_loop(db, tmp_path, run_on_startup=True):
    worker = FakeWorker(
        WorkerConfig(db_path=db, check_interval_seconds=3600, run_on_startup=run_on_startup)
    )
    clock = Clock()
    requests = []
    loop = Loop(
        worker,
        clock=clock,
        heartbeat_file=tmp_path / "heartbeat",
        process_requests=lambda: requests.append(clock.now),
    )
    return loop, worker, clock, requests


def test_cycle_on_startup_then_every_interval(db, tmp_path):
    loop, worker, clock, requests = make_loop(db, tmp_path)

    loop.tick()
    clock.now += 3599
    loop.tick()
    clock.now += 1
    loop.tick()

    assert worker.cycles == 2
    assert len(requests) == 3
    assert (tmp_path / "heartbeat").exists()


def test_cycle_due_during_sleep_runs_at_once(db, tmp_path):
    loop, worker, clock, _ = make_loop(db, tmp_path)
    loop.tick()

    clock.now += 4 * 3600  # the host slept through the planned cycle
    loop.tick()

    assert worker.cycles == 2


def test_default_clock_counts_suspended_time():
    worker = FakeWorker(WorkerConfig(db_path=":memory:"))

    assert Loop(worker).clock is suspend_aware_clock
    assert abs(suspend_aware_clock() - time.clock_gettime(time.CLOCK_BOOTTIME)) < 1


def test_no_cycle_on_startup_when_disabled(db, tmp_path):
    loop, worker, _, _ = make_loop(db, tmp_path, run_on_startup=False)

    loop.tick()

    assert worker.cycles == 0


def test_alert_retry_between_cycles(db, tmp_path):
    loop, worker, clock, _ = make_loop(db, tmp_path)
    loop.tick()

    clock.now += 301
    loop.tick()

    assert worker.deliveries == 1


def test_db_heartbeat(db, tmp_path):
    loop, _, _, _ = make_loop(db, tmp_path)
    with connect_rw(db) as conn:
        conn.execute("UPDATE worker_status SET heartbeat_at = 'old'")

    loop.tick()

    with connect_rw(db) as conn:
        assert conn.execute("SELECT heartbeat_at FROM worker_status").fetchone()[0] != "old"


def test_backlog_of_unchecked_endpoints_skips_the_sleep(db, tmp_path):
    loop, worker, _, _ = make_loop(db, tmp_path)
    worker.unchecked = 2

    loop.tick()
    assert loop.backlog is True
    loop.tick()
    assert loop.backlog is True
    loop.tick()
    assert loop.backlog is False


def test_queued_checks_go_first_and_skip_the_sleep(db, tmp_path):
    loop, worker, _, _ = make_loop(db, tmp_path)
    worker.queued, worker.unchecked = 1, 1

    loop.tick()
    assert (worker.queued, worker.unchecked, loop.backlog) == (0, 1, True)
    loop.tick()
    assert (worker.unchecked, loop.backlog) == (0, True)
    loop.tick()
    assert loop.backlog is False


def test_run_survives_a_failing_tick_and_stops(db, tmp_path, monkeypatch):
    loop, _, _, _ = make_loop(db, tmp_path)
    monkeypatch.setattr(worker_main, "TICK_SECONDS", 0.01)
    calls = []

    def bad_tick():
        calls.append(1)
        if len(calls) == 3:
            loop.stop.set()
        raise sqlite3.OperationalError("database is locked")

    loop.tick = bad_tick
    thread = threading.Thread(target=loop.run)
    thread.start()
    thread.join(timeout=5)

    assert not thread.is_alive()
    assert len(calls) == 3


# --- main(): startup failures ------------------------------------------------------------


def test_main_bad_config_exits_2(monkeypatch, capsys):
    monkeypatch.setenv("CHECK_INTERVAL_SECONDS", "soon")

    assert worker_main.main([]) == 2
    assert "CHECK_INTERVAL_SECONDS" in capsys.readouterr().err


def test_main_missing_log_dir_exits_1(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("LOG_DIR", str(tmp_path / "missing"))
    monkeypatch.setenv("DB_PATH", str(tmp_path / "app.db"))

    assert worker_main.main([]) == 1
    assert "does not exist" in capsys.readouterr().err


def test_main_refuses_legacy_db(monkeypatch, tmp_path):
    db = tmp_path / "app.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE settings (key TEXT)")
    conn.commit()
    conn.close()
    (tmp_path / "logs").mkdir()
    monkeypatch.setenv("LOG_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("DB_PATH", str(db))

    try:
        assert worker_main.main([]) == 1
    finally:
        import logging

        for handler in list(logging.getLogger().handlers):
            logging.getLogger().removeHandler(handler)
            handler.close()
    assert "migration_refused" in (tmp_path / "logs" / "worker.log").read_text()


def _close_log_handlers():
    import logging

    for handler in list(logging.getLogger().handlers):
        logging.getLogger().removeHandler(handler)
        handler.close()


def _env(monkeypatch, tmp_path, ipc_dir):
    (tmp_path / "logs").mkdir()
    monkeypatch.setenv("LOG_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("DB_PATH", str(tmp_path / "app.db"))
    monkeypatch.setenv("IPC_DIR", str(ipc_dir))


def test_main_ipc_unavailable_exits_1(monkeypatch, tmp_path):
    blocker = tmp_path / "ipc"
    blocker.write_text("a file where the directory should be")
    _env(monkeypatch, tmp_path, blocker)

    try:
        assert worker_main.main([]) == 1
    finally:
        _close_log_handlers()
    assert "event=ipc_unavailable" in (tmp_path / "logs" / "worker.log").read_text()


def test_main_starts_and_stops(monkeypatch, tmp_path):
    _env(monkeypatch, tmp_path, tmp_path / "ipc")
    ran = []
    monkeypatch.setattr(Loop, "run", lambda self: ran.append(self.process_requests))

    try:
        assert worker_main.main([]) == 0
    finally:
        _close_log_handlers()
    assert len(ran) == 1
    assert (tmp_path / "ipc" / "requests").is_dir()
    log_text = (tmp_path / "logs" / "worker.log").read_text()
    assert "event=worker_ready schema_version=5" in log_text
    assert "event=email_alerts state=off reason=EMAIL_ALERTS=off" in log_text  # opt-in
    assert "event=stop component=worker" in log_text


def test_cycle_keeps_heartbeat_between_endpoints(db, tmp_path):
    loop, worker, _, requests = make_loop(db, tmp_path)
    loop.tick()
    heartbeat = tmp_path / "heartbeat"
    heartbeat.unlink()

    worker.between()  # what run_cycle calls after each endpoint

    assert heartbeat.exists()
    assert len(requests) == 2


# --- backup and restore commands ------------------------------------------


def _db_env(monkeypatch, tmp_path):
    db = tmp_path / "data" / "app.db"
    db.parent.mkdir()
    monkeypatch.setenv("DB_PATH", str(db))
    migrate(str(db))
    return db


def _hosts(db):
    with closing(sqlite3.connect(db)) as conn, conn:
        return [r[0] for r in conn.execute("SELECT host FROM endpoints ORDER BY id")]


def _add_host(db, host):
    with closing(sqlite3.connect(db)) as conn, conn:
        conn.execute(
            "INSERT INTO endpoints (host, port, created_at, updated_at) VALUES (?, 443, 'x', 'x')",
            (host,),
        )


def test_backup_and_restore(monkeypatch, tmp_path, capsys):
    db = _db_env(monkeypatch, tmp_path)
    _add_host(db, "a.test")

    assert worker_main.main(["backup"]) == 0
    [copy] = (db.parent / "backups").glob("app-*-manual.db")
    assert str(copy) in capsys.readouterr().out
    assert oct(copy.stat().st_mode & 0o777) == "0o640"

    _add_host(db, "b.test")  # changes after the backup are lost by the restore
    assert worker_main.main(["restore", str(copy)]) == 0
    out = capsys.readouterr().out
    assert _hosts(db) == ["a.test"]
    [safety] = (db.parent / "backups").glob("app-*-pre-restore.db")
    assert str(safety) in out
    assert _hosts(safety) == ["a.test", "b.test"]  # the replaced database is kept


def test_manual_backups_are_not_rotated(monkeypatch, tmp_path):
    db = _db_env(monkeypatch, tmp_path)
    for _ in range(3):
        backup(str(db), "manual")
    for i in range(BACKUPS_KEPT + 2):
        backup(str(db), f"v{i:03d}")

    names = [p.name for p in (db.parent / "backups").iterdir()]
    assert sum("-manual" in n for n in names) == 3
    assert sum("-manual" not in n for n in names) == BACKUPS_KEPT


def test_restore_refuses_while_worker_runs(monkeypatch, tmp_path, capsys):
    db = _db_env(monkeypatch, tmp_path)
    copy = backup(str(db), "manual")

    with worker_main.worker_lock(str(db)):  # a running worker holds the lock
        assert worker_main.main(["restore", str(copy)]) == 1
    assert "the worker is running" in capsys.readouterr().err
    assert not list((db.parent / "backups").glob("*pre-restore*"))
    assert worker_main.main(["restore", str(copy)]) == 0  # released with the process


def test_second_worker_refuses_to_start_without_touching_the_log(monkeypatch, tmp_path, capsys):
    _env(monkeypatch, tmp_path, tmp_path / "ipc")
    with worker_main.worker_lock(str(tmp_path / "app.db")):
        assert worker_main.main([]) == 1
    assert "event=worker_already_running" in capsys.readouterr().err
    assert not (tmp_path / "logs" / "worker.log").exists()  # one writing process per file


@pytest.mark.parametrize(
    ("content", "reason"),
    [
        (b"not a database at all, just text" * 10, "not a SQLite database"),
        (None, "not a TLSight database"),
        ("future", "newer than this version knows"),
    ],
)
def test_restore_refuses_foreign_files(monkeypatch, tmp_path, capsys, content, reason):
    db = _db_env(monkeypatch, tmp_path)
    source = tmp_path / "source.db"
    if content is None:
        with closing(sqlite3.connect(source)) as conn:
            conn.execute("CREATE TABLE t (x)")
    elif content == "future":
        source.write_bytes(db.read_bytes())
        with closing(sqlite3.connect(source)) as conn, conn:
            conn.execute("INSERT INTO schema_migrations VALUES (999, 'x', 'x', 'x')")
    else:
        source.write_bytes(content)
    _add_host(db, "keep.test")

    assert worker_main.main(["restore", str(source)]) == 1
    assert reason in capsys.readouterr().err
    assert _hosts(db) == ["keep.test"]


def test_unusable_smtp_password_file_is_reported_at_startup(monkeypatch, tmp_path):
    _env(monkeypatch, tmp_path, tmp_path / "ipc")
    for name, value in {
        "SMTP_HOST": "smtp.example.test",
        "SMTP_USER": "me@example.test",
        "SMTP_FROM": "me@example.test",
        "ALERT_TO": "you@example.test",
        "EMAIL_ALERTS": "on",
        "SMTP_PASSWORD_FILE": str(tmp_path / "missing" / "smtp_password"),
    }.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(Loop, "run", lambda self: None)

    try:
        assert worker_main.main([]) == 0
    finally:
        _close_log_handlers()
    log_text = (tmp_path / "logs" / "worker.log").read_text()
    # without a password email stays off, and the log says why
    assert "event=email_alerts state=off reason=SMTP_password_not_set" in log_text
    assert "WARNING tlsight.worker event=smtp_password_unusable" in log_text
    assert "No such file or directory" in log_text
