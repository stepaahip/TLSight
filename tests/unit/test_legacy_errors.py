"""User-facing error texts of the legacy check (app/ssl_check.py)."""

import socket
import ssl

import pytest
from app.ssl_check import describe_check_error


@pytest.mark.parametrize(
    ("exc", "expected"),
    [
        (
            socket.gaierror(socket.EAI_NONAME, "Name or service not known"),
            "DNS lookup failed: host not found",
        ),
        (
            socket.gaierror(socket.EAI_AGAIN, "Temporary failure in name resolution"),
            "DNS lookup failed: Temporary failure in name resolution",
        ),
        (
            ConnectionRefusedError(111, "Connection refused"),
            "Connection refused (nothing listens on this port)",
        ),
        (TimeoutError("timed out"), "Connection timed out"),
        (ConnectionResetError(104, "Connection reset by peer"), "Connection reset by the server"),
        (OSError(113, "No route to host"), "Network error: No route to host"),
        (RuntimeError("Server did not provide certificate data"), "Check failed: RuntimeError"),
    ],
)
def test_describe_check_error(exc, expected):
    assert describe_check_error(exc) == expected


def test_tls_error_uses_reason():
    exc = ssl.SSLError(1, "[SSL: WRONG_VERSION_NUMBER] wrong version number")
    exc.reason = "WRONG_VERSION_NUMBER"

    assert describe_check_error(exc) == "TLS handshake failed: WRONG_VERSION_NUMBER"


def test_version_string(monkeypatch):
    from app import version

    monkeypatch.delenv("GIT_COMMIT", raising=False)
    assert version.version_string() == f"v{version.__version__}"
    monkeypatch.setenv("GIT_COMMIT", "abc1234")
    assert version.version_string() == f"v{version.__version__} (abc1234)"
