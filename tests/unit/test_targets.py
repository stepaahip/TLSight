import ipaddress
import socket

import pytest

from ssl_monitor.worker.targets import (
    TargetDenied,
    TargetPolicy,
    address_denial,
    normalize_host,
    resolve_target,
)

POLICY = TargetPolicy()
PRIVATE_OK = TargetPolicy(allowed_private_networks=(ipaddress.ip_network("10.29.0.0/16"),))


def fake_resolver(*addresses):
    calls = []

    def resolve(host, port, **kwargs):
        calls.append(host)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, port)) for a in addresses]

    resolve.calls = calls
    return resolve


def failing_resolver(host, port, **kwargs):
    raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Example.COM.", "example.com"),
        ("  example.com ", "example.com"),
        ("приклад.укр", "xn--80aikifvh.xn--j1amh"),
        ("192.0.2.10", "192.0.2.10"),
        ("[2001:db8::1]", "2001:db8::1"),
    ],
)
def test_normalize_host(raw, expected):
    assert normalize_host(raw) == expected


@pytest.mark.parametrize(
    "raw", ["", "exa mple.com", "-bad.com", "bad-.com", "a..b", "x" * 64 + ".com", "a_b.com"]
)
def test_normalize_host_rejects(raw):
    with pytest.raises(TargetDenied):
        normalize_host(raw)


@pytest.mark.parametrize("raw", ["sedcdsc", "localhost", "Intranet."])
def test_single_label_host_is_refused(raw):
    with pytest.raises(TargetDenied, match="fully qualified name"):
        normalize_host(raw)


@pytest.mark.parametrize(
    ("ip", "reason"),
    [
        ("127.0.0.1", "loopback"),
        ("::1", "loopback"),
        ("169.254.169.254", "link-local"),
        ("fe80::1", "link-local"),
        ("224.0.0.1", "multicast"),
        ("0.0.0.0", "unspecified"),  # noqa: S104 - an address to deny, not a bind
        ("240.0.0.1", "reserved"),
        ("10.0.0.5", "private"),
        ("192.168.1.1", "private"),
        ("100.64.0.1", "private"),
        ("fd00::1", "private"),
        ("::ffff:127.0.0.1", "loopback (IPv4 embedded in IPv6)"),
        ("::ffff:10.0.0.1", "private"),
        ("64:ff9b::a9fe:a9fe", "link-local (IPv4 embedded in IPv6)"),
    ],
)
def test_denied_addresses(ip, reason):
    denial = address_denial(ipaddress.ip_address(ip), POLICY)

    assert denial is not None
    assert denial.startswith(reason)


@pytest.mark.parametrize("ip", ["93.184.215.14", "2606:4700::1111", "::ffff:93.184.215.14"])
def test_public_addresses_allowed(ip):
    assert address_denial(ipaddress.ip_address(ip), POLICY) is None


def test_allowed_private_network():
    assert address_denial(ipaddress.ip_address("10.29.4.5"), PRIVATE_OK) is None
    assert address_denial(ipaddress.ip_address("10.30.4.5"), PRIVATE_OK) is not None
    assert address_denial(ipaddress.ip_address("127.0.0.1"), PRIVATE_OK) == "loopback"


def test_resolves_once_and_keeps_dns_order():
    resolver = fake_resolver("93.184.215.14", "93.184.215.15", "93.184.215.14")

    target = resolve_target("Example.com", 443, None, POLICY, resolver=resolver)

    assert resolver.calls == ["example.com"]
    assert target.addresses == ("93.184.215.14", "93.184.215.15")
    assert target.sni == "example.com"


def test_one_denied_address_denies_the_check():
    """D33: one forbidden address among several refuses the whole check."""
    resolver = fake_resolver("93.184.215.14", "10.0.0.5")

    with pytest.raises(TargetDenied, match=r"example\.com resolves to 10\.0\.0\.5, which is priv"):
        resolve_target("example.com", 443, None, POLICY, resolver=resolver)


@pytest.mark.parametrize("port", [80, 22, 6379, True, "443"])
def test_port_not_allowed(port):
    with pytest.raises(TargetDenied, match="is not allowed"):
        resolve_target("example.com", port, None, POLICY, resolver=fake_resolver("93.184.215.14"))


def test_connect_ip_is_validated_and_skips_dns():
    resolver = fake_resolver("93.184.215.14")

    target = resolve_target("example.com", 443, "10.29.0.10", PRIVATE_OK, resolver=resolver)

    assert target.addresses == ("10.29.0.10",)
    assert target.sni == "example.com"
    assert resolver.calls == []


@pytest.mark.parametrize(
    ("connect_ip", "message"),
    [("10.1.1.1", "connect_ip 10.1.1.1 is private"), ("nope", "not an IP address")],
)
def test_connect_ip_denied(connect_ip, message):
    with pytest.raises(TargetDenied, match=message):
        resolve_target("example.com", 443, connect_ip, POLICY, resolver=fake_resolver())


def test_ip_literal_host_has_no_sni():
    target = resolve_target("93.184.215.14", 443, None, POLICY, resolver=failing_resolver)

    assert target.sni is None
    assert target.addresses == ("93.184.215.14",)


def test_ip_literal_host_denied():
    with pytest.raises(TargetDenied, match=r"host 127\.0\.0\.1 is loopback"):
        resolve_target("127.0.0.1", 443, None, POLICY, resolver=failing_resolver)


def test_dns_failure_propagates():
    with pytest.raises(socket.gaierror):
        resolve_target("nope.example", 443, None, POLICY, resolver=failing_resolver)
