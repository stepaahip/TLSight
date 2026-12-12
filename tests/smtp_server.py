"""Minimal local SMTP server for tests (127.0.0.1): EHLO, optional STARTTLS, AUTH PLAIN,
MAIL, RCPT, DATA, QUIT. Records received messages and credentials. No network."""

from __future__ import annotations

import base64
import socket
import ssl
import threading
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa


class LocalSmtpServer:
    def __init__(self, *, tls_context: ssl.SSLContext | None = None, reject_auth: bool = False):
        self.tls_context = tls_context
        self.reject_auth = reject_auth
        self.messages: list[str] = []
        self.logins: list[tuple[str, str]] = []
        self._sock = socket.socket()
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(4)
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def __enter__(self) -> LocalSmtpServer:
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._stop.set()
        self._sock.close()
        self._thread.join(timeout=5)

    def _serve(self) -> None:
        self._sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except OSError:
                continue
            try:
                self._session(conn)
            except OSError, ssl.SSLError:
                pass
            finally:
                conn.close()

    def _session(self, conn: socket.socket) -> None:
        tls_sockets: list[ssl.SSLSocket] = []
        try:
            self._dialog(conn, tls_sockets)
        finally:
            for tls in tls_sockets:
                tls.close()

    def _dialog(self, conn: socket.socket, tls_sockets: list[ssl.SSLSocket]) -> None:
        conn.settimeout(5)
        f = conn.makefile("rwb")

        def send(line: str) -> None:
            f.write(line.encode() + b"\r\n")
            f.flush()

        send("220 test ESMTP")
        while True:
            line = f.readline().decode().rstrip("\r\n")
            if not line:
                return
            cmd = line.split(" ", 1)[0].upper()
            if cmd == "EHLO":
                extras = ["250-STARTTLS"] if self.tls_context else []
                for extra in ["250-test greets you", *extras]:
                    send(extra)
                send("250 AUTH PLAIN")
            elif cmd == "STARTTLS" and self.tls_context:
                send("220 Go ahead")
                f.close()
                conn = self.tls_context.wrap_socket(conn, server_side=True)
                tls_sockets.append(conn)
                f = conn.makefile("rwb")
            elif cmd == "AUTH":
                _, user, password = base64.b64decode(line.split()[2]).decode().split("\0")
                self.logins.append((user, password))
                send("535 Bad credentials" if self.reject_auth else "235 OK")
            elif cmd in ("MAIL", "RCPT", "RSET", "NOOP"):
                send("250 OK")
            elif cmd == "DATA":
                send("354 End with .")
                data = []
                while (row := f.readline().decode()) not in (".\r\n", ""):
                    data.append(row)
                self.messages.append("".join(data))
                send("250 Queued")
            elif cmd == "QUIT":
                send("221 Bye")
                return
            else:
                send("502 Not implemented")


def trusted_starttls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ssl.SSLContext:
    """A server context for 127.0.0.1 signed by a generated CA that the mailer trusts.

    The mailer always verifies the SMTP server (no plain-text mode): tests replace its
    default context with one that trusts only this CA, keeping the host name check.
    """
    from tests.conftest import make_cert
    from tests.tls_server import write_cert_and_key
    from tlsight.worker import mailer

    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_der = make_cert(cn="Test SMTP CA", key=ca_key, san_dns=(), ca=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    der = make_cert(
        cn="127.0.0.1",
        key=key,
        issuer_cn="Test SMTP CA",
        issuer_key=ca_key,
        san_dns=(),
        san_ip=("127.0.0.1",),
        serial=2,
    )
    ca_dir = tmp_path / "smtp-ca"
    ca_dir.mkdir()
    ca_file, _ = write_cert_and_key(ca_dir, ca_der, ca_key)
    cert_file, key_file = write_cert_and_key(tmp_path, der, key)

    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(cert_file, key_file)
    monkeypatch.setattr(mailer, "_tls_context", lambda: ssl.create_default_context(cafile=ca_file))
    return server
