import sqlite3
import threading

import pytest

from ssl_monitor.common.config import WorkerConfig
from ssl_monitor.common.db import connect_rw
from ssl_monitor.worker import main as worker_main
from ssl_monitor.worker import store
from ssl_monitor.worker.main import Loop
from ssl_monitor.worker.migrate import migrate


class FakeWorker:
    def __init__(self, config):
        self.config = config
        self.cycles = 0
        self.deliveries = 0
        self.unchecked = 0  # how many calls of check_unchecked() still find work

    def delete_old_checks(self):
        self.retentions = getattr(self, "retentions", 0) + 1
        return 0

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

    assert worker_main.main() == 2
    assert "CHECK_INTERVAL_SECONDS" in capsys.readouterr().err


def test_main_missing_log_dir_exits_1(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("LOG_DIR", str(tmp_path / "missing"))

    assert worker_main.main() == 1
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
        assert worker_main.main() == 1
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
        assert worker_main.main() == 1
    finally:
        _close_log_handlers()
    assert "event=ipc_unavailable" in (tmp_path / "logs" / "worker.log").read_text()


def test_main_starts_and_stops(monkeypatch, tmp_path):
    _env(monkeypatch, tmp_path, tmp_path / "ipc")
    ran = []
    monkeypatch.setattr(Loop, "run", lambda self: ran.append(self.process_requests))

    try:
        assert worker_main.main() == 0
    finally:
        _close_log_handlers()
    assert len(ran) == 1
    assert (tmp_path / "ipc" / "requests").is_dir()
    log_text = (tmp_path / "logs" / "worker.log").read_text()
    assert "event=worker_ready schema_version=2" in log_text
    assert "event=stop component=worker" in log_text


def test_cycle_keeps_heartbeat_between_endpoints(db, tmp_path):
    loop, worker, _, requests = make_loop(db, tmp_path)
    loop.tick()
    heartbeat = tmp_path / "heartbeat"
    heartbeat.unlink()

    worker.between()  # what run_cycle calls after each endpoint

    assert heartbeat.exists()
    assert len(requests) == 2
