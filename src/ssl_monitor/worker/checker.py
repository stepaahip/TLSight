"""TLS check of one endpoint (worker only).

1. `resolve_target` applies the target policy and resolves DNS once (targets.py).
2. The validated addresses are tried in DNS order (D34): an address that cannot be reached
   (refused, timeout, unreachable) moves on to the next one; once a TCP connection is open,
   that address decides the result.
3. The handshake uses CERT_NONE to **read** any certificate (expired, self-signed, wrong host).
   It says nothing about trust; the verifying handshake comes in Phase 5 (architecture §7).
"""

from __future__ import annotations

import socket
import ssl
import time
from dataclasses import dataclass

from ssl_monitor.worker.targets import (
    Resolver,
    TargetDenied,
    TargetPolicy,
    ValidatedTarget,
    resolve_target,
)
from ssl_monitor.worker.x509 import CertificateParseError, LeafInfo, parse_leaf


@dataclass(frozen=True, slots=True)
class Timeouts:
    connect: float = 5.0
    handshake: float = 5.0


@dataclass(frozen=True, slots=True)
class CheckResult:
    """`ok` with `leaf`, or not `ok` with a short user-facing `error`.

    `resolved_ips`: every address DNS returned, in order (D39); None when no DNS lookup was
    made (manual `connect_ip`, IP literal host) or it failed or was denied.
    """

    ok: bool
    error: str | None
    connected_ip: str | None
    duration_ms: int
    leaf: LeafInfo | None = None
    resolved_ips: tuple[str, ...] | None = None


class _Unreachable(Exception):
    """TCP connect to one address failed; the next address may be tried."""

    def __init__(self, cause: OSError) -> None:
        super().__init__(str(cause))
        self.cause = cause


class FetchError(Exception):
    """Fetching the certificate failed; `connected_ip` is the address that decided it."""

    def __init__(self, cause: BaseException, connected_ip: str) -> None:
        super().__init__(str(cause))
        self.cause = cause
        self.connected_ip = connected_ip


def describe_error(exc: BaseException) -> str:
    """Short, user-facing description of a failed check. No traces, no internal paths."""
    match exc:
        case TargetDenied():
            return f"target denied: {exc.reason}"
        case CertificateParseError():
            return f"invalid certificate: {exc}"
        case socket.gaierror() if exc.errno in (
            socket.EAI_NONAME,
            getattr(socket, "EAI_NODATA", None),
        ):
            return "DNS lookup failed: host not found"
        case socket.gaierror():
            return f"DNS lookup failed: {exc.strerror or 'temporary failure'}"
        case ConnectionRefusedError():
            return "Connection refused (nothing listens on this port)"
        case TimeoutError():
            return "Connection timed out"
        case ssl.SSLError():
            reason = getattr(exc, "reason", None) or type(exc).__name__
            return f"TLS handshake failed: {reason}"
        case ConnectionResetError():
            return "Connection reset by the server"
        case OSError() if exc.errno is not None:
            return f"Network error: {exc.strerror or exc}"
        case _:
            return f"Check failed: {type(exc).__name__}"


def _reading_context() -> ssl.SSLContext:
    """Context that accepts any certificate, used only to read it (CLAUDE.md security rules)."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    # CERT_NONE on purpose: this handshake only reads the certificate; trust status comes
    # from a separate verifying handshake (Phase 5) and is never derived from this one.
    context.verify_mode = ssl.CERT_NONE
    return context


def _fetch_leaf_der(address: str, target: ValidatedTarget, timeouts: Timeouts) -> bytes:
    try:
        sock = socket.create_connection((address, target.port), timeout=timeouts.connect)
    except OSError as exc:
        raise _Unreachable(exc) from exc
    with sock:
        sock.settimeout(timeouts.handshake)
        with _reading_context().wrap_socket(sock, server_hostname=target.sni) as tls:
            der = tls.getpeercert(binary_form=True)
    if not der:
        raise CertificateParseError("the server sent no certificate")
    return der


def fetch(target: ValidatedTarget, timeouts: Timeouts) -> tuple[str, LeafInfo]:
    """Connect to the validated addresses in order; return (address used, leaf).

    Raises FetchError: the last unreachable address, or the first reachable one that failed.
    """
    last: FetchError | None = None
    for address in target.addresses:
        try:
            der = _fetch_leaf_der(address, target, timeouts)
            return address, parse_leaf(der)
        except _Unreachable as exc:
            last = FetchError(exc.cause, address)
        except (OSError, CertificateParseError) as exc:
            raise FetchError(exc, address) from exc
    if last is None:
        raise FetchError(socket.gaierror(socket.EAI_NONAME, "no addresses"), "")
    raise last


def run_check(
    host: str,
    port: int,
    connect_ip: str | None,
    policy: TargetPolicy,
    timeouts: Timeouts,
    *,
    resolver: Resolver = socket.getaddrinfo,
) -> CheckResult:
    """Policy + DNS + TLS + parsing. Never raises for endpoint problems: they are results."""
    started = time.monotonic()

    def elapsed() -> int:
        return int((time.monotonic() - started) * 1000)

    try:
        target = resolve_target(host, port, connect_ip, policy, resolver=resolver)
    except (TargetDenied, OSError) as exc:  # policy or DNS: nothing was connected
        return CheckResult(False, describe_error(exc), None, elapsed())
    resolved = target.addresses if not connect_ip and target.sni is not None else None
    try:
        address, leaf = fetch(target, timeouts)
    except FetchError as exc:
        return CheckResult(
            False, describe_error(exc.cause), exc.connected_ip or None, elapsed(), None, resolved
        )
    return CheckResult(True, None, address, elapsed(), leaf, resolved)
