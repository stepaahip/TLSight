"""Worker service on a real SQLite DB with a fake checker and a fake mail sender."""

import logging
from dataclasses import replace
from datetime import timedelta

import pytest

from tests.conftest import make_cert
from tlsight.common.clock import to_iso, utc_now
from tlsight.common.config import SmtpConfig, WorkerConfig
from tlsight.common.db import connect_ro, connect_rw
from tlsight.worker import store
from tlsight.worker.checker import CheckResult
from tlsight.worker.mailer import MailError
from tlsight.worker.migrate import migrate
from tlsight.worker.service import ALERT_RETRY_WINDOW, Worker
from tlsight.worker.x509 import parse_leaf

SMTP = SmtpConfig(host="smtp.test", mail_from="m@example.test", alert_to=("a@example.test",))


class FakeChecker:
    def __init__(self):
        self.days = 90
        self.fail = False
        self.calls = []
        self._leaves = {}

    def __call__(self, host, port, connect_ip, policy, timeouts, *, cadata=None):
        self.calls.append(host)
        self.connect_ip = connect_ip
        self.cadata = cadata
        if self.fail:
            return CheckResult(False, "Connection timed out", "192.0.2.1", 5, None, ("192.0.2.1",))
        # Same certificate for the same (host, days): a real host serves a stable cert.
        key = (host, self.days)
        if key not in self._leaves:
            now = utc_now()
            self._leaves[key] = parse_leaf(
                make_cert(
                    cn=host,
                    not_before=now - timedelta(days=1),
                    not_after=now + timedelta(days=self.days, hours=1),
                )
            )
        leaf = self._leaves[key]
        return CheckResult(True, None, "192.0.2.1", 7, leaf, ("192.0.2.1", "2001:db8::1"))


class FakeSender:
    def __init__(self):
        self.sent = []
        self.error = None

    def __call__(self, smtp, subject, body):
        if self.error:
            raise MailError(self.error)
        self.sent.append(subject)


@pytest.fixture
def db(tmp_path):
    path = str(tmp_path / "app.db")
    migrate(path)
    return path


def add(db, host, enabled=True):
    with connect_rw(db) as conn:
        cur = conn.execute(
            "INSERT INTO endpoints (host, port, enabled, created_at, updated_at)"
            " VALUES (?, 443, ?, 'x', 'x')",
            (host, int(enabled)),
        )
        return cur.lastrowid


@pytest.fixture
def worker(db):
    w = Worker(
        WorkerConfig(db_path=db, smtp=SMTP, email_alerts_switch=True),
        check=FakeChecker(),
        send=FakeSender(),
    )
    with connect_rw(db) as conn:
        store.record_start(conn, "2026-12-09T00:00:00Z", "0.2.0-dev", None)
    return w


def rows(db, sql):
    with connect_ro(db) as conn:
        return [tuple(r) for r in conn.execute(sql).fetchall()]


def test_cycle_checks_only_enabled_endpoints(db, worker):
    add(db, "a.test")
    add(db, "b.test", enabled=False)

    assert worker.run_cycle() == 1
    assert worker.check.calls == ["a.test"]
    [(ok, ip, resolved, not_after, trigger)] = rows(
        db, "SELECT ok, connected_ip, resolved_ips_json, not_after_utc, trigger FROM checks"
    )
    assert (ok, ip, trigger) == (1, "192.0.2.1", "scheduled")
    assert resolved == '["192.0.2.1", "2001:db8::1"]'
    assert not_after.endswith("Z")
    [(finished, checked)] = rows(
        db, "SELECT last_cycle_finished_at, last_cycle_checked FROM worker_status"
    )
    assert finished is not None
    assert checked == 1


def test_expiring_alert_is_sent_once(db, worker):
    add(db, "a.test")
    worker.check.days = 10

    worker.run_cycle()
    worker.run_cycle()

    assert worker.send.sent == ["[TLSight] Expiring in 10 days: a.test:443"]
    assert rows(db, "SELECT kind, threshold_days, status, attempts FROM alerts_sent") == [
        ("expiring", 14, "sent", 1)
    ]


def test_failed_send_is_retried_for_24_hours_then_given_up(db, worker, caplog):
    """D49: retried on every delivery run while the alert is younger than 24 h."""
    add(db, "a.test")
    worker.check.days = 10
    worker.send.error = "SMTP connection failed: Connection refused"

    worker.run_cycle()
    for _ in range(10):
        worker.deliver_alerts()
    assert rows(db, "SELECT status, attempts FROM alerts_sent") == [("pending", 11)]

    with connect_rw(db) as conn:  # queued 24 h ago
        conn.execute(
            "UPDATE alerts_sent SET created_at = ?", (to_iso(utc_now() - ALERT_RETRY_WINDOW),)
        )
    with caplog.at_level(logging.WARNING, logger="tlsight.worker"):
        worker.deliver_alerts()
        worker.deliver_alerts()  # given up: not tried again

    [(status, attempts, error)] = rows(db, "SELECT status, attempts, last_error FROM alerts_sent")
    assert (status, attempts) == ("failed", 12)
    assert error == "SMTP connection failed: Connection refused"
    [final] = [r for r in caplog.records if "final=True" in r.getMessage()]
    assert final.levelno == logging.ERROR
    assert worker.send.sent == []


def test_retry_succeeds_without_duplicate(db, worker):
    add(db, "a.test")
    worker.check.days = 10
    worker.send.error = "SMTP error 451"
    worker.run_cycle()

    worker.send.error = None
    worker.deliver_alerts()
    worker.deliver_alerts()

    assert worker.send.sent == ["[TLSight] Expiring in 10 days: a.test:443"]
    assert rows(db, "SELECT status, attempts FROM alerts_sent") == [("sent", 2)]


@pytest.mark.parametrize(
    "change", [{"smtp": SmtpConfig()}, {"email_alerts_switch": False}], ids=["no-smtp", "paused"]
)
def test_email_alerts_off_queue_nothing_but_keep_the_state(db, worker, caplog, change):
    worker.config = replace(worker.config, **change)
    add(db, "a.test")
    worker.check.days = 10
    caplog.set_level(logging.INFO)

    worker.run_cycle()

    assert worker.send.sent == []
    assert rows(db, "SELECT count(*) FROM alerts_sent") == [(0,)]
    assert rows(db, "SELECT threshold_days FROM alert_state") == [(14,)]
    assert "event=alert_skipped endpoint_id=1 kind=expiring reason=email_alerts_off" in caplog.text
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]

    # switched on again: what happened while off is not sent, the next threshold is
    worker.config = replace(worker.config, smtp=SMTP, email_alerts_switch=True)
    worker.check.days = 6
    worker.run_cycle()

    assert worker.send.sent == ["[TLSight] Expiring in 6 days: a.test:443"]


def test_alerts_queued_before_switching_off_wait(db, worker):
    add(db, "a.test")
    worker.check.days = 10
    worker.send.error = "server down"
    worker.run_cycle()
    worker.config = replace(worker.config, email_alerts_switch=False)
    worker.send.error = None

    assert worker.deliver_alerts() == 0
    assert worker.send.sent == []
    assert rows(db, "SELECT status FROM alerts_sent") == [("pending",)]


def test_error_state_after_three_failed_cycles_without_email(db, worker):
    """D45: failures are shown in the UI (alert state), never emailed."""
    add(db, "a.test")
    worker.check.fail = True

    for _ in range(4):
        worker.run_cycle()

    assert worker.send.sent == []
    [(state, failures)] = rows(db, "SELECT state, consecutive_failures FROM alert_state")
    assert (state, failures) == ("error", 4)
    assert rows(db, "SELECT count(*) FROM checks WHERE ok = 0") == [(4,)]


def test_disabled_endpoint_manual_check_stores_but_does_not_alert(db, worker):
    endpoint_id = add(db, "a.test", enabled=False)
    worker.check.days = 3
    with connect_ro(db) as conn:
        endpoint = store.get_endpoint(conn, endpoint_id)

    worker.check_endpoint(endpoint, "manual")
    worker.deliver_alerts()

    assert rows(db, "SELECT trigger FROM checks") == [("manual",)]
    assert rows(db, "SELECT count(*) FROM alerts_sent") == [(0,)]
    assert worker.send.sent == []


def test_endpoint_deleted_during_check_is_skipped(db, worker):
    endpoint_id = add(db, "a.test")
    with connect_ro(db) as conn:
        endpoint = store.get_endpoint(conn, endpoint_id)
    with connect_rw(db) as conn:
        conn.execute("DELETE FROM endpoints WHERE id = ?", (endpoint_id,))

    assert worker.check_endpoint(endpoint, "manual") is None
    assert rows(db, "SELECT count(*) FROM checks") == [(0,)]


def test_stop_between_endpoints(db, worker):
    import threading

    add(db, "a.test")
    add(db, "b.test")
    stop = threading.Event()
    stop.set()

    assert worker.run_cycle(stop) == 0


def test_check_unchecked_takes_oldest_enabled_endpoint_without_checks(db, worker):
    checked = add(db, "checked.test")
    worker.check_endpoint(store.Endpoint(checked, "checked.test", 443, None, True), "manual")
    add(db, "off.test", enabled=False)
    add(db, "first.test")
    add(db, "second.test")
    worker.check.calls.clear()

    assert worker.check_unchecked() is True
    assert worker.check_unchecked() is True
    assert worker.check_unchecked() is False

    assert worker.check.calls == ["first.test", "second.test"]
    triggers = rows(
        db,
        "SELECT e.host, c.trigger FROM checks c JOIN endpoints e ON e.id = c.endpoint_id"
        " WHERE e.host = 'first.test'",
    )
    assert triggers == [("first.test", "scheduled")]


def test_check_unchecked_failed_check_is_not_repeated(db, worker):
    add(db, "down.test")
    worker.check.fail = True

    assert worker.check_unchecked() is True
    assert worker.check_unchecked() is False
