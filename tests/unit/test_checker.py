import socket
import ssl
from datetime import timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from ssl_monitor.worker import checker
from ssl_monitor.worker.checker import FetchError, Timeouts, describe_error, fetch, run_check
from ssl_monitor.worker.targets import TargetDenied, TargetPolicy, ValidatedTarget
from tests.conftest import NOW, make_cert
from tests.tls_server import LocalServer, write_cert_and_key

FAST = Timeouts(connect=1, handshake=1)


@pytest.fixture(scope="module")
def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def tls_server(tmp_path, key, **cert_kwargs):
    der = make_cert(key=key, **cert_kwargs)
    cert_file, key_file = write_cert_and_key(tmp_path, der, key)
    return LocalServer("tls", cert_file, key_file)


def local_target(port, *addresses, sni="example.test"):
    """Tests connect to loopback, which the policy denies: build the target directly."""
    return ValidatedTarget("example.test", port, sni, addresses or ("127.0.0.1",))


def test_reads_certificate_and_sends_sni(tmp_path, key):
    with tls_server(tmp_path, key) as server:
        address, leaf = fetch(local_target(server.port), FAST)

    assert address == "127.0.0.1"
    assert leaf.subject == "O=Test Org,CN=example.test"
    assert server.sni_seen == ["example.test"]


def test_reads_expired_and_self_signed(tmp_path, key):
    with tls_server(
        tmp_path, key, not_before=NOW - timedelta(days=400), not_after=NOW - timedelta(days=3)
    ) as server:
        _, leaf = fetch(local_target(server.port), FAST)

    assert leaf.self_issued is True
    assert leaf.days_left(NOW) < 0


def test_ip_literal_sends_no_sni(tmp_path, key):
    with tls_server(tmp_path, key) as server:
        fetch(local_target(server.port, sni=None), FAST)

    assert server.sni_seen == [None]


def test_tries_next_address_when_unreachable(tmp_path, key):
    """D34: 127.0.0.2 has no listener (refused), 127.0.0.1 answers."""
    with tls_server(tmp_path, key) as server:
        address, _ = fetch(local_target(server.port, "127.0.0.2", "127.0.0.1"), FAST)

    assert address == "127.0.0.1"


def test_refused(unused_port):
    with pytest.raises(FetchError) as info:
        fetch(local_target(unused_port), FAST)

    assert describe_error(info.value.cause) == "Connection refused (nothing listens on this port)"
    assert info.value.connected_ip == "127.0.0.1"


def test_handshake_timeout():
    with LocalServer("silent") as server, pytest.raises(FetchError) as info:
        fetch(local_target(server.port), FAST)

    assert describe_error(info.value.cause) == "Connection timed out"


def test_not_tls():
    with LocalServer("plain") as server, pytest.raises(FetchError) as info:
        fetch(local_target(server.port), FAST)

    assert describe_error(info.value.cause).startswith(("TLS handshake failed", "Connection reset"))


@pytest.fixture
def unused_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# --- run_check: policy and DNS outcomes are results, never exceptions ----------------------


def test_run_check_denied_target_is_a_failed_result():
    result = run_check("a.test", 443, "127.0.0.1", TargetPolicy(), FAST)

    assert result.ok is False
    assert result.error == "target denied: connect_ip 127.0.0.1 is loopback"
    assert result.connected_ip is None
    assert result.leaf is None
    assert result.resolved_ips is None


def test_run_check_dns_failure():
    def resolver(*args, **kwargs):
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")

    result = run_check("nope.example", 443, None, TargetPolicy(), FAST, resolver=resolver)

    assert result.error == "DNS lookup failed: host not found"
    assert result.resolved_ips is None


def test_run_check_port_not_allowed():
    result = run_check("example.com", 22, None, TargetPolicy(), FAST)

    assert result.error.startswith("target denied: port 22 is not allowed")


@pytest.mark.parametrize(
    ("exc", "expected"),
    [
        (TargetDenied("x"), "target denied: x"),
        (
            socket.gaierror(socket.EAI_AGAIN, "Temporary failure"),
            "DNS lookup failed: Temporary failure",
        ),
        (TimeoutError(), "Connection timed out"),
        (ConnectionResetError(104, "reset"), "Connection reset by the server"),
        (OSError(113, "No route to host"), "Network error: No route to host"),
        (ValueError("x"), "Check failed: ValueError"),
    ],
)
def test_describe_error(exc, expected):
    assert describe_error(exc) == expected


def test_describe_tls_error():
    exc = ssl.SSLError(1, "wrong version")
    exc.reason = "WRONG_VERSION_NUMBER"

    assert describe_error(exc) == "TLS handshake failed: WRONG_VERSION_NUMBER"


PUBLIC = "93.184.215.14"  # never contacted: connections are redirected to loopback


def redirect(monkeypatch, port):
    """Every connection of the checker goes to 127.0.0.1:<port> (the address is kept)."""
    real = checker._connect
    seen = []

    def connect(address, _port, timeout):
        seen.append(address)
        return real("127.0.0.1", port, timeout)

    monkeypatch.setattr(checker, "_connect", connect)
    return seen


def public_resolver(host, port, **kwargs):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (PUBLIC, port))]


def test_run_check_success_records_address(monkeypatch, tmp_path, key):
    """Public address from DNS (policy passes), then the local server answers."""
    with tls_server(tmp_path, key) as server:
        seen = redirect(monkeypatch, server.port)
        result = run_check(
            "Example.test", 443, None, TargetPolicy(), FAST, resolver=public_resolver
        )

    assert result.ok is True
    assert result.error is None
    assert result.connected_ip == PUBLIC
    assert seen == [PUBLIC, PUBLIC]  # reading handshake, then verifying handshake
    assert result.leaf.subject == "O=Test Org,CN=example.test"
    assert result.duration_ms >= 0
    assert result.resolved_ips == (PUBLIC,)
    # Self-signed: read, but not trusted (system store).
    assert result.trust.status == "untrusted"
    assert "self-signed" in result.trust.reason
    assert [c.subject for c in result.presented_chain] == ["O=Test Org,CN=example.test"]


def test_run_check_unreachable_reports_address(unused_port, monkeypatch):
    redirect(monkeypatch, unused_port)

    result = run_check("example.test", 443, None, TargetPolicy(), FAST, resolver=public_resolver)

    assert result.ok is False
    assert result.error == "Connection refused (nothing listens on this port)"
    assert result.connected_ip == PUBLIC
    assert result.resolved_ips == (PUBLIC,)  # stored for failed checks too
    assert result.trust is None


def test_run_check_manual_connect_ip_has_no_resolved_list(monkeypatch, unused_port):
    redirect(monkeypatch, unused_port)

    result = run_check("example.test", 443, PUBLIC, TargetPolicy(), FAST)

    assert result.resolved_ips is None


def test_network_guard_blocks_real_addresses():
    """conftest: a test that tries to leave loopback fails instead of reaching the internet."""
    with socket.socket() as sock, pytest.raises(AssertionError, match="tests stay on loopback"):
        sock.connect((PUBLIC, 443))
