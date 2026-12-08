"""Legacy TLS check (replaced by ssl_monitor.worker in Phase 2, see docs/legacy-notes.md §5)."""

import socket
import ssl
from dataclasses import dataclass
from datetime import UTC, datetime

from cryptography import x509


@dataclass
class CertCheckResult:
    host: str
    port: int
    connect_ip: str | None

    not_after: str  # OpenSSL-style string, e.g. "Jun 15 12:00:00 2026 GMT"
    expiry_utc: str  # ISO 8601 (UTC)
    days_left: int

    subject: str
    issuer: str
    serial_number: str | None
    san: list[str]


def _x509_name_to_string(name: x509.Name) -> str:
    """Render a name as "commonName=..., organizationName=..."."""
    parts = []
    for attr in name:
        oid_name = attr.oid._name or attr.oid.dotted_string
        parts.append(f"{oid_name}={attr.value}")
    return ", ".join(parts)


def _get_cert_info_from_der(der_bytes: bytes):
    """Parse a DER certificate: not_after string, expiry, subject, issuer, serial, DNS SAN."""
    cert = x509.load_der_x509_certificate(der_bytes)

    expiry_dt = cert.not_valid_after_utc
    not_after_str = expiry_dt.strftime("%b %d %H:%M:%S %Y GMT")

    subject = _x509_name_to_string(cert.subject)
    issuer = _x509_name_to_string(cert.issuer)
    serial_number = format(cert.serial_number, "x").upper()

    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        san = ext.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        san = []

    return not_after_str, expiry_dt, subject, issuer, serial_number, san


def describe_check_error(exc: BaseException) -> str:
    """Short, user-facing description of a failed check (stored in checks.error, shown in UI).

    No stack traces or internal paths; the raw exception goes to the log only.
    """
    match exc:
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


def check_ssl_cert(
    host: str, port: int = 443, connect_ip: str | None = None, timeout: int = 10
) -> CertCheckResult:
    """Connect to connect_ip or host, handshake with SNI = host, parse the leaf certificate.

    CERT_NONE: reads expired or untrusted certificates too; no trust or hostname status.
    """
    target = connect_ip if connect_ip else host

    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    with (
        socket.create_connection((target, port), timeout=timeout) as sock,
        context.wrap_socket(sock, server_hostname=host) as ssock,
    ):
        der_bytes = ssock.getpeercert(binary_form=True)

    if not der_bytes:
        raise RuntimeError("Server did not provide certificate data")

    not_after_str, expiry_dt, subject, issuer, serial_number, san = _get_cert_info_from_der(
        der_bytes
    )

    days_left = (expiry_dt - datetime.now(UTC)).days

    return CertCheckResult(
        host=host,
        port=port,
        connect_ip=connect_ip,
        not_after=not_after_str,
        expiry_utc=expiry_dt.isoformat(),
        days_left=days_left,
        subject=subject,
        issuer=issuer,
        serial_number=serial_number,
        san=san,
    )
