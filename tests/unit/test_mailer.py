import socket
import ssl

import pytest

from tests.conftest import make_cert
from tests.smtp_server import LocalSmtpServer, trusted_starttls
from tests.tls_server import write_cert_and_key
from tlsight.common.config import SmtpConfig
from tlsight.worker.mailer import MailError, send


def smtp(port, **kw):
    base = {
        "host": "127.0.0.1",
        "port": port,
        "tls": "starttls",
        "mail_from": "monitor@example.test",
        "alert_to": ("a@example.test", "b@example.test"),
        "timeout_seconds": 5,
    }
    return SmtpConfig(**{**base, **kw})


@pytest.fixture
def tls(tmp_path, monkeypatch):
    return trusted_starttls(tmp_path, monkeypatch)


def test_sends_message(tls):
    with LocalSmtpServer(tls_context=tls) as server:
        send(smtp(server.port), "[TLSight] EXPIRED: example.test:443", "body text\n")

    [message] = server.messages
    assert "Subject: [TLSight] EXPIRED: example.test:443" in message
    assert "To: a@example.test, b@example.test" in message
    assert "body text" in message
    assert server.logins == []


def test_login_with_password_file(tmp_path, tls):
    secret = tmp_path / "smtp_password"
    secret.write_text("app-password\n")

    with LocalSmtpServer(tls_context=tls) as server:
        send(smtp(server.port, user="me@example.test", password_file=str(secret)), "s", "b")

    assert server.logins == [("me@example.test", "app-password")]


def test_auth_failure_hides_password(tmp_path, tls):
    secret = tmp_path / "smtp_password"
    secret.write_text("app-password")

    with (
        LocalSmtpServer(tls_context=tls, reject_auth=True) as server,
        pytest.raises(MailError) as info,
    ):
        send(smtp(server.port, user="me@example.test", password_file=str(secret)), "s", "b")

    assert str(info.value) == "SMTP authentication failed (535)"
    assert "app-password" not in str(info.value)


def test_missing_password_file(tmp_path):
    with pytest.raises(MailError, match=r"SMTP password file .*No such file"):
        send(smtp(1, user="me", password_file=str(tmp_path / "missing")), "s", "b")


def test_not_configured():
    with pytest.raises(MailError, match="not configured"):
        send(SmtpConfig(), "s", "b")


def test_connection_refused():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]

    with pytest.raises(MailError, match="SMTP connection failed"):
        send(smtp(port), "s", "b")


def test_starttls_verifies_server_certificate(tmp_path):
    """The worker sends credentials to SMTP: an untrusted server certificate is refused."""
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert_file, key_file = write_cert_and_key(
        tmp_path, make_cert(key=key, san_ip=("127.0.0.1",)), key
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_file, key_file)

    with LocalSmtpServer(tls_context=context) as server, pytest.raises(MailError, match="TLS"):
        send(smtp(server.port, tls="starttls"), "s", "b")

    assert server.messages == []


def test_empty_password_file_fails_before_connecting(tmp_path):
    secret = tmp_path / "smtp_password"
    secret.write_text("\n")

    with pytest.raises(MailError, match=r"password file .* is empty"):
        # Port 9 (discard) would refuse; the error proves no connection was attempted.
        send(smtp(9, user="me@example.test", password_file=str(secret)), "s", "b")


def test_server_without_starttls_is_refused(tmp_path):
    """No plain-text fallback: a server that does not offer STARTTLS gets nothing."""
    secret = tmp_path / "smtp_password"
    secret.write_text("app-password")

    with LocalSmtpServer() as server, pytest.raises(MailError, match="SMTPNotSupportedError"):
        send(smtp(server.port, user="me@example.test", password_file=str(secret)), "s", "b")

    assert server.logins == []
    assert server.messages == []
