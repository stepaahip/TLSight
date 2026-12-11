"""Target policy: which host, port and addresses a check may connect to (architecture §6).

Applied by the worker on **every** check (D29). DNS is resolved once per check; every resulting
address must pass, otherwise the whole check is refused (D33). The checker then connects only
to these validated addresses, so there is no second lookup between validation and use.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from ssl_monitor.common.config import Network, WorkerConfig

type IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
type Resolver = Callable[..., Sequence[tuple]]

MAX_HOST_LENGTH = 253
_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


class TargetDenied(Exception):
    """The target is not allowed by the policy; `reason` is safe to show and store."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class TargetPolicy:
    allowed_ports: tuple[int, ...] = (443, 8443)
    allowed_private_networks: tuple[Network, ...] = ()

    @classmethod
    def from_config(cls, config: WorkerConfig) -> TargetPolicy:
        return cls(config.allowed_ports, config.allowed_private_networks)


@dataclass(frozen=True, slots=True)
class ValidatedTarget:
    """A target whose addresses all passed the policy. `sni` is None for IP literals."""

    host: str
    port: int
    sni: str | None
    addresses: tuple[str, ...]


def normalize_host(host: str) -> str:
    """Lower-case ASCII hostname (IDN as punycode) or a canonical IP literal.

    Raises TargetDenied for anything that is not a valid hostname or IP address.
    """
    text = host.strip().rstrip(".")
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        pass
    if not text:
        raise TargetDenied("host is empty")
    try:
        ascii_host = text.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise TargetDenied("host is not a valid hostname") from None
    if len(ascii_host) > MAX_HOST_LENGTH:
        raise TargetDenied(f"host is longer than {MAX_HOST_LENGTH} characters")
    labels = ascii_host.split(".")
    if not all(_LABEL_RE.match(label) for label in labels):
        raise TargetDenied("host is not a valid hostname")
    # A single label ("sedcdsc") is a typo far more often than an intended host; public
    # certificates are never issued for one (owner feedback 2026-12-11).
    if len(labels) < 2:
        raise TargetDenied("host must be a fully qualified name, e.g. example.com")
    return ascii_host


def _embedded_ipv4(ip: IPAddress) -> ipaddress.IPv4Address | None:
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        if ip in _NAT64:
            return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return None


def address_denial(ip: IPAddress, policy: TargetPolicy) -> str | None:
    """Why `ip` may not be checked, or None when it is allowed."""
    inner = _embedded_ipv4(ip)
    if inner is not None:
        reason = address_denial(inner, policy)
        return f"{reason} (IPv4 embedded in IPv6)" if reason else None
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link-local"
    if ip.is_multicast:
        return "multicast"
    if ip.is_unspecified:
        return "unspecified"
    if ip.is_reserved:
        return "reserved"
    if not ip.is_global:
        if any(ip in network for network in policy.allowed_private_networks):
            return None
        return "private, not in ALLOWED_PRIVATE_NETWORKS"
    return None


def _parse_ip(text: str, what: str) -> IPAddress:
    try:
        return ipaddress.ip_address(text.strip().split("%", 1)[0])
    except ValueError:
        raise TargetDenied(f"{what} is not an IP address") from None


def resolve_target(
    host: str,
    port: int,
    connect_ip: str | None,
    policy: TargetPolicy,
    *,
    resolver: Resolver = socket.getaddrinfo,
) -> ValidatedTarget:
    """Validate host and port, resolve once, validate every address.

    Raises TargetDenied, or socket.gaierror when DNS fails.
    """
    name = normalize_host(host)
    if isinstance(port, bool) or not isinstance(port, int) or port not in policy.allowed_ports:
        allowed = ", ".join(str(p) for p in policy.allowed_ports)
        raise TargetDenied(f"port {port} is not allowed (ALLOWED_PORTS: {allowed})")

    try:
        literal: IPAddress | None = ipaddress.ip_address(name)
    except ValueError:
        literal = None

    if connect_ip:
        candidates = [_parse_ip(connect_ip, "connect_ip")]
    elif literal is not None:
        candidates = [literal]
    else:
        infos = resolver(name, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
        candidates = []
        for info in infos:
            ip = _parse_ip(str(info[4][0]), "resolved address")
            if ip not in candidates:
                candidates.append(ip)
        if not candidates:
            raise socket.gaierror(socket.EAI_NONAME, "no addresses")

    for ip in candidates:
        reason = address_denial(ip, policy)
        if reason:
            if connect_ip:
                raise TargetDenied(f"connect_ip {ip} is {reason}")
            if literal is not None:
                raise TargetDenied(f"host {ip} is {reason}")
            raise TargetDenied(f"{name} resolves to {ip}, which is {reason}")

    return ValidatedTarget(
        host=name,
        port=port,
        sni=None if literal is not None else name,
        addresses=tuple(str(ip) for ip in candidates),
    )


@dataclass(frozen=True, slots=True)
class StaticTarget:
    """Canonical values to store for an endpoint; DNS is checked on every check, not here."""

    host: str
    port: int
    connect_ip: str | None


def validate_static(
    host: str, port: int, connect_ip: str | None, policy: TargetPolicy
) -> StaticTarget:
    """Everything the policy can say without DNS: host syntax, allowed port, IP literals.

    Raises TargetDenied with a reason that is safe to show.
    """
    name = normalize_host(host)
    if isinstance(port, bool) or not isinstance(port, int) or port not in policy.allowed_ports:
        allowed = ", ".join(str(p) for p in policy.allowed_ports)
        raise TargetDenied(f"port {port} is not allowed (ALLOWED_PORTS: {allowed})")
    try:
        literal: IPAddress | None = ipaddress.ip_address(name)
    except ValueError:
        literal = None
    if literal is not None:
        reason = address_denial(literal, policy)
        if reason:
            raise TargetDenied(f"host {literal} is {reason}")
    ip_text = None
    if connect_ip is not None:
        ip = _parse_ip(connect_ip, "connect_ip")
        reason = address_denial(ip, policy)
        if reason:
            raise TargetDenied(f"connect_ip {ip} is {reason}")
        ip_text = str(ip)
    return StaticTarget(name, port, ip_text)
