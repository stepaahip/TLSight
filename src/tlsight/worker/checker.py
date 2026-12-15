"""TLS check of one endpoint (worker only).

1. `resolve_target` applies the target policy and resolves DNS once (targets.py).
2. The validated addresses are tried in DNS order: an address that cannot be reached
   (refused, timeout, unreachable) moves on to the next one; once a TCP connection is open,
   that address decides the result.
3. The first handshake uses CERT_NONE to **read** any certificate and the chain as sent
   (expired, self-signed, wrong host). It says nothing about trust.
4. A second handshake to the same address verifies against the system CA store with hostname
   check (architecture, "TLS check"): `trust_status` and the verified chain come only from it.
"""

from __future__ import annotations

import socket
import ssl
import time
from dataclasses import dataclass

from tlsight.worker.targets import (
    Resolver,
    TargetDenied,
    TargetPolicy,
    ValidatedTarget,
    resolve_target,
)
from tlsight.worker.x509 import (
    CertificateParseError,
    ChainCert,
    LeafInfo,
    chain_certs,
    parse_leaf,
)

# OpenSSL verify codes for a name that does not match the certificate.
_HOSTNAME_MISMATCH_CODES = frozenset({62, 64})  # X509_V_ERR_HOSTNAME / IP_ADDRESS_MISMATCH


@dataclass(frozen=True, slots=True)
class Timeouts:
    connect: float = 5.0
    handshake: float = 5.0


@dataclass(frozen=True, slots=True)
class Trust:
    """Result of the verifying handshake. `status`: trusted, untrusted, hostname_mismatch or
    error (the verifying handshake itself failed, e.g. timeout); `reason` is user-facing."""

    status: str
    reason: str | None = None
    verified_chain: tuple[ChainCert, ...] = ()
    custom_ca: bool = False  # verified against the endpoint's own CA only


@dataclass(frozen=True, slots=True)
class CheckResult:
    """`ok` with `leaf`, or not `ok` with a short user-facing `error`.

    `resolved_ips`: every address DNS returned, in order; None when no DNS lookup was
    made (manual `connect_ip`, IP literal host) or it failed or was denied.
    """

    ok: bool
    error: str | None
    connected_ip: str | None
    duration_ms: int
    leaf: LeafInfo | None = None
    resolved_ips: tuple[str, ...] | None = None
    leaf_der: bytes | None = None
    presented_chain: tuple[ChainCert, ...] = ()
    trust: Trust | None = None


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
    """Context that accepts any certificate, used only to read it.

    Trust status comes from a separate verifying handshake (_verifying_context).
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # NOSONAR - reading handshake only
    context.check_hostname = False  # NOSONAR - reading handshake only, see below
    # CERT_NONE on purpose: this handshake only reads the certificate; trust status comes
    # from a separate verifying handshake and is never derived from this one.
    context.verify_mode = ssl.CERT_NONE  # NOSONAR - reading handshake only, see above
    return context


def _connect(address: str, port: int, timeout: float) -> socket.socket:
    """Every TCP connection of a check goes through here (tests point it at local servers)."""
    return socket.create_connection((address, port), timeout=timeout)


def _verifying_context(cafile: str | None, cadata: bytes | None = None) -> ssl.SSLContext:
    """System CA store, or only `cadata` (custom CA, DER) / `cafile` (tests) when given;
    CERT_REQUIRED and hostname check."""
    context = ssl.create_default_context(cafile=cafile, cadata=cadata)
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    return context


@dataclass(frozen=True, slots=True)
class Fetched:
    address: str
    leaf_der: bytes
    presented: tuple[bytes, ...]


def _fetch_der(address: str, target: ValidatedTarget, timeouts: Timeouts) -> Fetched:
    try:
        sock = _connect(address, target.port, timeouts.connect)
    except OSError as exc:
        raise _Unreachable(exc) from exc
    with sock:
        sock.settimeout(timeouts.handshake)
        with _reading_context().wrap_socket(sock, server_hostname=target.sni) as tls:
            der = tls.getpeercert(binary_form=True)
            presented = tuple(tls.get_unverified_chain() or ())
    if not der:
        raise CertificateParseError("the server sent no certificate")
    return Fetched(address, der, presented or (der,))


def verify(
    address: str,
    target: ValidatedTarget,
    timeouts: Timeouts,
    *,
    cafile: str | None = None,
    cadata: bytes | None = None,
) -> Trust:
    """Second handshake to the same address with verification (architecture, "TLS check")."""
    # The name to verify: the hostname, or the IP literal itself (matched against IP SANs).
    name = target.sni or target.host
    custom = cadata is not None
    try:
        with _connect(address, target.port, timeouts.connect) as sock:
            sock.settimeout(timeouts.handshake)
            context = _verifying_context(cafile, cadata)
            with context.wrap_socket(sock, server_hostname=name) as tls:
                verified = tuple(tls.get_verified_chain() or ())
    except ssl.SSLCertVerificationError as exc:
        reason = exc.verify_message or exc.reason or "certificate verify failed"
        if exc.verify_code in _HOSTNAME_MISMATCH_CODES:
            return Trust("hostname_mismatch", reason, custom_ca=custom)
        return Trust("untrusted", reason, custom_ca=custom)
    except OSError as exc:
        return Trust("error", describe_error(exc), custom_ca=custom)
    try:
        return Trust("trusted", None, chain_certs(verified), custom_ca=custom)
    except CertificateParseError as exc:
        return Trust("error", f"invalid certificate in the verified chain: {exc}", custom_ca=custom)


def fetch(target: ValidatedTarget, timeouts: Timeouts) -> tuple[str, LeafInfo]:
    """Connect to the validated addresses in order; return (address used, leaf)."""
    fetched = fetch_chain(target, timeouts)
    return fetched.address, parse_leaf(fetched.leaf_der)


def fetch_chain(target: ValidatedTarget, timeouts: Timeouts) -> Fetched:
    """Connect to the validated addresses in order; return what the first answer sent.

    Raises FetchError: the last unreachable address, or the first reachable one that failed.
    """
    last: FetchError | None = None
    for address in target.addresses:
        try:
            fetched = _fetch_der(address, target, timeouts)
            parse_leaf(fetched.leaf_der)
            return fetched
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
    cafile: str | None = None,
    cadata: bytes | None = None,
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
        fetched = fetch_chain(target, timeouts)
        leaf = parse_leaf(fetched.leaf_der)
        presented = chain_certs(fetched.presented)
    except FetchError as exc:
        return CheckResult(
            False, describe_error(exc.cause), exc.connected_ip or None, elapsed(), None, resolved
        )
    except CertificateParseError as exc:  # a broken certificate further down the chain
        presented = ()
        leaf = parse_leaf(fetched.leaf_der)
        trust = Trust("error", describe_error(exc))
    else:
        trust = verify(fetched.address, target, timeouts, cafile=cafile, cadata=cadata)
    return CheckResult(
        True,
        None,
        fetched.address,
        elapsed(),
        leaf,
        resolved,
        leaf_der=fetched.leaf_der,
        presented_chain=presented,
        trust=trust,
    )
