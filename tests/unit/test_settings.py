"""Settings page, worker side (roadmap D52): UI values override the environment, are validated
like it, apply at once, survive a restart and are published for web."""

import json
import logging

import pytest

from tests.unit.test_service import FakeChecker, FakeSender
from tests.unit.test_worker_main import Clock, FakeWorker, _close_log_handlers, _env
from tlsight.common import ipc
from tlsight.common.clock import utc_now
from tlsight.common.config import ConfigError, WorkerConfig, load_worker_config
from tlsight.common.db import connect_ro, connect_rw
from tlsight.worker import main as worker_main
from tlsight.worker import settings, store
from tlsight.worker.main import Loop
from tlsight.worker.migrate import migrate
from tlsight.worker.requests import RequestProcessor
from tlsight.worker.service import Worker

SMTP_ENV = {
    "SMTP_HOST": "smtp.example.test",
    "SMTP_FROM": "monitor@example.test",
    "ALERT_TO": "ops@example.test",
    "EMAIL_ALERTS": "on",
}


@pytest.fixture(autouse=True)
def _restore_root_level():
    root = logging.getLogger()
    before = root.level
    yield
    root.setLevel(before)


@pytest.fixture
def setup(tmp_path):
    db = str(tmp_path / "app.db")
    migrate(db)
    with connect_rw(db) as conn:
        store.record_start(conn, "2026-12-11T00:00:00Z", "1.0.0-dev", None)
    env = {"DB_PATH": db, "IPC_DIR": str(tmp_path / "ipc"), **SMTP_ENV}
    config = load_worker_config(env)
    worker = Worker(config, check=FakeChecker(), send=FakeSender(), env=env)
    return RequestProcessor(worker), db


def set_values(processor, values):
    config = processor.config
    request_id = ipc.submit(
        config.ipc_dir, "set_settings", {"values": values}, now=utc_now(), max_pending=100
    )
    processor.process()
    return ipc.take_result(config.ipc_dir, request_id)


def published(db):
    with connect_ro(db) as conn:
        row = conn.execute("SELECT settings_json, email_alerts FROM worker_status").fetchone()
    return json.loads(row[0]), row[1]


def stored(db):
    with connect_ro(db) as conn:
        return dict(conn.execute("SELECT key, value FROM ui_settings").fetchall())


# -- module -----------------------------------------------------------------------------------


def test_override_wins_and_is_validated_like_env():
    env = {"CHECK_INTERVAL_SECONDS": "7200", "THEME": "light"}

    config = settings.build(env, {"CHECK_INTERVAL_SECONDS": "3600"})

    assert (config.check_interval_seconds, config.theme) == (3600, "light")
    with pytest.raises(ConfigError, match="CHECK_INTERVAL_SECONDS: 10 is outside 60"):
        settings.build(env, {"CHECK_INTERVAL_SECONDS": "10"})
    with pytest.raises(ConfigError, match="THEME: 'blue' is not one of"):
        settings.build(env, {"THEME": "blue"})


def test_describe_sources_and_reset_values():
    env = {"CHECK_RETENTION_DAYS": "90", **SMTP_ENV}
    overrides = {"CHECK_RETENTION_DAYS": "30", "THEME": "dark"}
    config = settings.build(env, overrides)

    d = settings.describe(env, load_worker_config(env), config, overrides)

    assert d["values"]["CHECK_RETENTION_DAYS"] == {
        "value": "30",
        "source": "ui",
        "env_value": "90",
        "env_source": "env",
    }
    assert d["values"]["THEME"] == {
        "value": "dark",
        "source": "ui",
        "env_value": "system",
        "env_source": "default",
    }
    assert d["values"]["ALERT_TO"]["source"] == "env"
    assert d["values"]["CHECK_INTERVAL_SECONDS"] == {
        "value": "43200",
        "source": "default",
        "env_value": "43200",
        "env_source": "default",
    }
    assert d["smtp"] == {
        "host": "smtp.example.test",
        "port": 587,
        "tls": "starttls",
        "user": None,
        "password_set": True,
    }
    assert d["email_alerts"] == "on"
    assert "password" not in json.dumps(d).lower().replace('"password_set"', "")  # flag only


# -- set_settings request -----------------------------------------------------------------------


def test_change_applies_at_once_and_is_published(setup, caplog):
    processor, db = setup
    caplog.set_level(logging.INFO, "tlsight.worker")

    result = set_values(
        processor,
        {"EMAIL_ALERTS": "off", "ALERT_TO": " a@example.test, b@example.test ", "THEME": "dark"},
    )

    assert result["status"] == "ok"
    assert result["data"]["changed"] == ["THEME", "EMAIL_ALERTS", "ALERT_TO"]
    config = processor.worker.config
    assert config.email_alerts is False
    assert config.smtp.alert_to == ("a@example.test", "b@example.test")
    assert stored(db) == {
        "EMAIL_ALERTS": "off",
        "ALERT_TO": "a@example.test, b@example.test",
        "THEME": "dark",
    }
    data, email_alerts = published(db)
    assert email_alerts == 0
    assert data["values"]["ALERT_TO"]["source"] == "ui"
    assert data["values"]["ALERT_TO"]["env_value"] == "ops@example.test"
    assert data["email_alerts"] == "off reason=EMAIL_ALERTS=off"
    assert "event=settings_changed key=EMAIL_ALERTS old='on' new='off' source=ui" in caplog.text
    assert "event=email_alerts state=off reason=EMAIL_ALERTS=off" in caplog.text


def test_reset_returns_to_env(setup):
    processor, db = setup
    set_values(processor, {"ALERT_TO": "a@example.test"})

    result = set_values(processor, {"ALERT_TO": None})

    assert (result["status"], result["data"]["changed"]) == ("ok", ["ALERT_TO"])
    assert stored(db) == {}
    assert processor.worker.config.smtp.alert_to == ("ops@example.test",)
    assert published(db)[0]["values"]["ALERT_TO"]["source"] == "env"


@pytest.mark.parametrize(
    ("values", "error"),
    [
        ({"CHECK_INTERVAL_SECONDS": "30"}, "CHECK_INTERVAL_SECONDS: 30 is outside 60"),
        ({"CHECK_RETENTION_DAYS": "1"}, "CHECK_RETENTION_DAYS: 1 is outside 7"),
        ({"ALERT_TO": "not-an-email"}, "not an email address"),
        ({"ALERT_THRESHOLDS_DAYS": "30,0"}, "threshold 0 is outside"),
        ({"EMAIL_ALERTS": "maybe"}, "EMAIL_ALERTS: 'maybe' is not one of"),
    ],
)
def test_invalid_value_is_rejected_and_nothing_changes(setup, values, error):
    processor, db = setup
    before = processor.worker.config

    result = set_values(processor, values)

    assert result["status"] == "rejected"
    assert error in result["error"]
    assert "invalid configuration" not in result["error"]
    assert stored(db) == {}
    assert processor.worker.config is before


def test_removing_recipients_turns_email_off_with_a_reason(tmp_path):
    """SMTP_HOST in .env without recipients: not an error (they may be set on the page), but
    email alerts are off and the page says why."""
    db = str(tmp_path / "app.db")
    migrate(db)
    with connect_rw(db) as conn:
        store.record_start(conn, "2026-12-11T00:00:00Z", "1.0.0-dev", None)
    env = {
        "DB_PATH": db,
        "IPC_DIR": str(tmp_path / "ipc"),
        "SMTP_HOST": "smtp.example.test",
        "EMAIL_ALERTS": "on",
    }
    overrides = {"SMTP_FROM": "m@example.test", "ALERT_TO": "a@example.test"}
    with connect_rw(db) as conn:
        settings.save(conn, overrides, "2026-12-11T00:00:00Z")
    worker = Worker(settings.build(env, overrides), env=env)
    processor = RequestProcessor(worker)
    assert processor.config.email_alerts is True

    result = set_values(processor, {"ALERT_TO": None})

    assert result["status"] == "ok"
    assert processor.config.email_alerts is False
    data, email_alerts = published(db)
    assert (data["email_alerts"], email_alerts) == ("off reason=ALERT_TO_not_set", 0)


def test_lower_retention_deletes_old_checks_at_once(setup, monkeypatch):
    processor, _ = setup
    calls = []
    monkeypatch.setattr(processor.worker, "delete_old_checks", lambda: calls.append(1))

    set_values(processor, {"CHECK_RETENTION_DAYS": "400"})
    assert calls == []
    set_values(processor, {"CHECK_RETENTION_DAYS": "30"})
    assert calls == [1]


def test_new_interval_moves_the_running_wait(db_and_loop):
    loop, worker, clock = db_and_loop
    loop.tick()  # cycle on startup
    assert worker.cycles == 1

    clock.now += 1800
    loop.tick()
    assert worker.cycles == 1
    worker.config = WorkerConfig(db_path=worker.config.db_path, check_interval_seconds=900)
    loop.tick()  # 1800 s since the last cycle > the new 900 s interval
    assert worker.cycles == 2


@pytest.fixture
def db_and_loop(tmp_path):
    db = str(tmp_path / "app.db")
    migrate(db)
    with connect_rw(db) as conn:
        store.record_start(conn, "2026-12-11T00:00:00Z", "1.0.0-dev", None)
    worker = FakeWorker(WorkerConfig(db_path=db, check_interval_seconds=3600))
    clock = Clock()
    loop = Loop(worker, clock=clock, heartbeat_file=tmp_path / "heartbeat")
    return loop, worker, clock


# -- startup ------------------------------------------------------------------------------------


def _start_worker(monkeypatch, tmp_path, overrides, **env):
    _env(monkeypatch, tmp_path, tmp_path / "ipc")
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    db = str(tmp_path / "app.db")
    migrate(db)
    with connect_rw(db) as conn:
        settings.save(conn, overrides, "2026-12-11T00:00:00Z")
    seen = []
    monkeypatch.setattr(Loop, "run", lambda self: seen.append(self.worker.config))
    try:
        assert worker_main.main([]) == 0
    finally:
        _close_log_handlers()
    return seen[0], db, (tmp_path / "logs" / "worker.log").read_text()


def test_saved_values_apply_after_restart(monkeypatch, tmp_path):
    config, db, log_text = _start_worker(
        monkeypatch, tmp_path, {"CHECK_INTERVAL_SECONDS": "7200", "EMAIL_ALERTS": "off"}, **SMTP_ENV
    )

    assert config.check_interval_seconds == 7200
    assert config.email_alerts is False
    data, email_alerts = published(db)
    assert (data["values"]["CHECK_INTERVAL_SECONDS"]["source"], data["error"]) == ("ui", None)
    assert email_alerts == 0
    assert "event=setting_from_ui key=CHECK_INTERVAL_SECONDS value='7200'" in log_text
    assert "event=email_alerts state=off reason=EMAIL_ALERTS=off" in log_text


def test_saved_values_that_no_longer_fit_env_fall_back_to_env(monkeypatch, tmp_path):
    """E.g. SMTP_HOST was added to .env later, but recipients were reset on the page: the
    worker starts with .env alone, logs an ERROR and the page shows the reason."""
    config, db, log_text = _start_worker(
        monkeypatch, tmp_path, {"SMTP_FROM": "not-an-email"}, CHECK_RETENTION_DAYS="90"
    )

    assert config.check_retention_days == 90
    assert config.smtp.mail_from is None
    data, _ = published(db)
    assert "SMTP_FROM: not an email address" in data["error"]
    assert data["values"]["SMTP_FROM"]["source"] == "default"
    assert "ERROR tlsight.worker event=settings_invalid using=env" in log_text


def test_log_level_applies_at_once(setup, caplog):
    processor, db = setup
    caplog.set_level(logging.INFO)

    result = set_values(processor, {"LOG_LEVEL": "WARNING"})

    assert result["status"] == "ok"
    assert result["data"]["changed"] == ["LOG_LEVEL"]
    assert logging.getLogger().level == logging.WARNING
    assert "event=log_level_changed old=INFO new=WARNING source=settings" in caplog.text
    data, _ = published(db)
    assert (data["values"]["LOG_LEVEL"]["value"], data["values"]["LOG_LEVEL"]["source"]) == (
        "WARNING",
        "ui",
    )


def test_saved_log_level_applies_after_startup_lines(monkeypatch, tmp_path):
    _, _, log_text = _start_worker(monkeypatch, tmp_path, {"LOG_LEVEL": "DEBUG"})

    # The start line uses .env (INFO); the saved level follows once the DB is read.
    assert "event=start component=worker" in log_text
    assert "event=log_level_changed old=INFO new=DEBUG source=settings" in log_text
