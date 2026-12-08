"""Parse a leaf certificate (DER) into plain values.

Network-free: the TLS code hands DER bytes to this module. Unknown values are ``None``
(never ``0`` or ``""``). Field names are final in Phase 5 (architecture §7).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

# A leaf certificate larger than this is refused (architecture §6: peer certificate size capped).
MAX_DER_BYTES = 64 * 1024


class CertificateParseError(ValueError):
    """The bytes are not a certificate this module accepts."""


@dataclass(frozen=True, slots=True)
class PublicKeyInfo:
    type: str
    bits: int | None
    curve: str | None


@dataclass(frozen=True, slots=True)
class LeafInfo:
    subject: str
    issuer: str
    serial_hex: str
    not_before_utc: datetime
    not_after_utc: datetime
    san_dns: tuple[str, ...]
    san_ip: tuple[str, ...]
    fingerprint_sha256: str
    public_key: PublicKeyInfo
    signature_hash: str | None
    signature_algorithm_oid: str
    self_issued: bool

    def days_left(self, now: datetime) -> int:
        """Whole days until expiry, rounded down; negative once expired."""
        if now.tzinfo is None:
            raise ValueError("now must be timezone-aware")
        return (self.not_after_utc - now).days


def _public_key_info(cert: x509.Certificate) -> PublicKeyInfo:
    key = cert.public_key()
    match key:
        case rsa.RSAPublicKey():
            return PublicKeyInfo("RSA", key.key_size, None)
        case ec.EllipticCurvePublicKey():
            return PublicKeyInfo("EC", key.key_size, key.curve.name)
        case ed25519.Ed25519PublicKey():
            return PublicKeyInfo("Ed25519", 256, None)
        case ed448.Ed448PublicKey():
            return PublicKeyInfo("Ed448", 456, None)
        case dsa.DSAPublicKey():
            return PublicKeyInfo("DSA", key.key_size, None)
        case _:
            return PublicKeyInfo(type(key).__name__, None, None)


def _san(cert: x509.Certificate) -> tuple[tuple[str, ...], tuple[str, ...]]:
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        return (), ()
    dns = tuple(ext.value.get_values_for_type(x509.DNSName))
    ips = tuple(str(ip) for ip in ext.value.get_values_for_type(x509.IPAddress))
    return dns, ips


def parse_leaf(der: bytes) -> LeafInfo:
    """Parse a DER-encoded certificate. Raises CertificateParseError on bad input."""
    if not der:
        raise CertificateParseError("empty certificate")
    if len(der) > MAX_DER_BYTES:
        raise CertificateParseError(f"certificate larger than {MAX_DER_BYTES} bytes")
    try:
        cert = x509.load_der_x509_certificate(der)
    except ValueError as exc:
        raise CertificateParseError("not a DER X.509 certificate") from exc

    sig_hash = cert.signature_hash_algorithm
    san_dns, san_ip = _san(cert)
    return LeafInfo(
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        serial_hex=format(cert.serial_number, "X"),
        not_before_utc=cert.not_valid_before_utc,
        not_after_utc=cert.not_valid_after_utc,
        san_dns=san_dns,
        san_ip=san_ip,
        fingerprint_sha256=cert.fingerprint(hashes.SHA256()).hex().upper(),
        public_key=_public_key_info(cert),
        signature_hash=sig_hash.name if sig_hash is not None else None,
        signature_algorithm_oid=cert.signature_algorithm_oid.dotted_string,
        self_issued=cert.subject == cert.issuer,
    )
