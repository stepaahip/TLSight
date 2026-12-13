"""Alert flow end to end (roadmap Phase 6): the real checker against a local TLS server, the
real mailer against a local SMTP server, a controlled clock. No network: the checker's
connections are redirected to 127.0.0.1 and DNS is a fake resolver.

30-day alert → 14-day alert → expired while SMTP is down → worker restart → the expired
alert is sent once → renewal → recovery. Every email exactly once.
"""

import functools
import socket
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from tests.conftest import make_cert
from tests.smtp_server import LocalSmtpServer, trusted_starttls
from tests.tls_server import LocalServer, write_cert_and_key
from tests.unit.test_service import add
from tlsight.common.config import SmtpConfig, WorkerConfig
from tlsight.common.db import connect_ro
from tlsight.worker import checker, service
from tlsight.worker.checker import run_check
from tlsight.worker.migrate import migrate
from tlsight.worker.service import Worker

PUBLIC = "93.184.215.14"  # never contacted: connections are redirected to loopback
T0 = datetime.now(UTC).replace(microsecond=0)


def resolver(host, port, **kwargs):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (PUBLIC, port))]


def smtp(port):
    return SmtpConfig(
        host="127.0.0.1",
        port=port,
        tls="starttls",
        mail_from="monitor@example.test",
        alert_to=("ops@example.test",),
        timeout_seconds=3,
    )


def closed_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Env:
    def __init__(self, tmp_path, monkeypatch):
        self.tmp_path = tmp_path
        self.monkeypatch = monkeypatch
        self.db = str(tmp_path / "app.db")
        migrate(self.db)
        add(self.db, "a.test")
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.now = T0
        monkeypatch.setattr(service, "utc_now", lambda: self.now)
        self.real_connect = checker._connect
        self.smtp_tls = trusted_starttls(tmp_path, monkeypatch)

    def worker(self, smtp_port):
        config = WorkerConfig(db_path=self.db, smtp=smtp(smtp_port), email_alerts_switch=True)
        return Worker(config, check=functools.partial(run_check, resolver=resolver))

    def serve(self, not_after, serial):
        der = make_cert(
            cn="a.test",
            key=self.key,
            san_dns=("a.test",),
            not_before=T0 - timedelta(days=60),
            not_after=not_after,
            serial=serial,
        )
        directory = self.tmp_path / str(serial)
        directory.mkdir()
        server = LocalServer("tls", *write_cert_and_key(directory, der, self.key))
        real = self.real_connect
        self.monkeypatch.setattr(
            checker, "_connect", lambda _a, _p, timeout: real("127.0.0.1", server.port, timeout)
        )
        return server

    def alerts(self):
        with connect_ro(self.db) as conn:
            return [
                tuple(r)
                for r in conn.execute("SELECT kind, threshold_days, status FROM alerts_sent")
            ]


@pytest.fixture
def env(tmp_path, monkeypatch):
    return Env(tmp_path, monkeypatch)


def subjects(server):
    return [
        line
        for m in server.messages
        for line in m.splitlines()
        if line.startswith("Subject: [TLSight]")
    ]


def test_alert_flow_sends_every_email_once(env):
    expires = T0 + timedelta(days=20, hours=1)
    with env.serve(expires, serial=1), LocalSmtpServer(tls_context=env.smtp_tls) as mail:
        worker = env.worker(mail.port)
        worker.run_cycle()  # 20 days left: 30-day threshold
        worker.run_cycle()  # same state: nothing new
        env.now = T0 + timedelta(days=7)
        worker.run_cycle()  # 13 days left: 14-day threshold
        worker.run_cycle()
        assert subjects(mail) == [
            "Subject: [TLSight] Expiring in 20 days: a.test:443",
            "Subject: [TLSight] Expiring in 13 days: a.test:443",
        ]

        env.now = T0 + timedelta(days=21)
        down = env.worker(closed_port())
        down.run_cycle()  # expired, SMTP refuses: stays pending
        down.deliver_alerts()
        assert env.alerts()[-1] == ("expired", None, "pending")

        restarted = env.worker(mail.port)  # e.g. docker compose up -d --force-recreate
        restarted.deliver_alerts()
        restarted.run_cycle()
        restarted.deliver_alerts()
        assert subjects(mail)[2:] == ["Subject: [TLSight] EXPIRED: a.test:443"]

    with (
        env.serve(T0 + timedelta(days=400), serial=2),
        LocalSmtpServer(tls_context=env.smtp_tls) as mail,
    ):
        renewed = env.worker(mail.port)
        renewed.run_cycle()  # new certificate: recovery
        renewed.run_cycle()
        assert subjects(mail) == ["Subject: [TLSight] Recovered: a.test:443"]

    assert env.alerts() == [
        ("expiring", 30, "sent"),
        ("expiring", 14, "sent"),
        ("expired", None, "sent"),
        ("recovery", None, "sent"),
    ]
