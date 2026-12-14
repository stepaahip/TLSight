"""Parse a leaf certificate (DER) into plain values.

Network-free: the TLS code hands DER bytes to this module. Unknown values are ``None``
(never ``0`` or ``""``). Field names: architecture, "TLS check".
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.hazmat.primitives.serialization.pkcs7 import serialize_certificates
from cryptography.x509.oid import AuthorityInformationAccessOID

# A leaf certificate larger than this is refused.
MAX_DER_BYTES = 64 * 1024
# Chains longer than this are cut (stored and shown): real chains have 2-4 certificates.
MAX_CHAIN_LENGTH = 10

# Common signature algorithms by OID; an unknown OID keeps only its dotted string.
_SIGNATURE_NAMES = {
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "Ed25519",  # NOSONAR - an OID, not an IP address
    "1.3.101.113": "Ed448",  # NOSONAR - an OID, not an IP address
}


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


def load(der: bytes) -> x509.Certificate:
    """Load DER bytes with the size cap. Raises CertificateParseError on bad input."""
    if not der:
        raise CertificateParseError("empty certificate")
    if len(der) > MAX_DER_BYTES:
        raise CertificateParseError(f"certificate larger than {MAX_DER_BYTES} bytes")
    try:
        return x509.load_der_x509_certificate(der)
    except ValueError as exc:
        raise CertificateParseError("not a DER X.509 certificate") from exc


def fingerprint(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex().upper()


def parse_leaf(der: bytes) -> LeafInfo:
    """Parse a DER-encoded certificate. Raises CertificateParseError on bad input."""
    cert = load(der)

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
        fingerprint_sha256=fingerprint(cert),
        public_key=_public_key_info(cert),
        signature_hash=sig_hash.name if sig_hash is not None else None,
        signature_algorithm_oid=cert.signature_algorithm_oid.dotted_string,
        self_issued=cert.subject == cert.issuer,
    )


# -- details ---------------------------------------------------------------------------------


def _iso(value: datetime) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def _aia(cert: x509.Certificate) -> tuple[list[str], list[str]]:
    try:
        ext = cert.extensions.get_extension_for_class(x509.AuthorityInformationAccess)
    except x509.ExtensionNotFound:
        return [], []
    issuers, ocsp = [], []
    for desc in ext.value:
        if isinstance(desc.access_location, x509.UniformResourceIdentifier):
            if desc.access_method == AuthorityInformationAccessOID.CA_ISSUERS:
                issuers.append(desc.access_location.value)
            elif desc.access_method == AuthorityInformationAccessOID.OCSP:
                ocsp.append(desc.access_location.value)
    return issuers, ocsp


@dataclass(frozen=True, slots=True)
class ChainCert:
    """One certificate of a chain: DER for storage and downloads, summary for the UI."""

    der: bytes
    fingerprint_sha256: str
    subject: str
    issuer: str
    not_after_utc: datetime

    def summary(self) -> dict[str, str]:
        return {
            "subject": self.subject,
            "issuer": self.issuer,
            "not_after_utc": _iso(self.not_after_utc),
            "fingerprint_sha256": self.fingerprint_sha256,
        }


def chain_certs(ders: list[bytes] | tuple[bytes, ...]) -> tuple[ChainCert, ...]:
    """Parse a chain (leaf first) as sent or as verified, at most MAX_CHAIN_LENGTH entries.

    Raises CertificateParseError when a certificate cannot be parsed.
    """
    result = []
    for der in list(ders)[:MAX_CHAIN_LENGTH]:
        cert = load(der)
        result.append(
            ChainCert(
                der=der,
                fingerprint_sha256=fingerprint(cert),
                subject=cert.subject.rfc4514_string(),
                issuer=cert.issuer.rfc4514_string(),
                not_after_utc=cert.not_valid_after_utc,
            )
        )
    return tuple(result)


def details(
    leaf_der: bytes, presented: tuple[ChainCert, ...], verified: tuple[ChainCert, ...]
) -> dict[str, Any]:
    """`details_json` of a check (architecture, "TLS check"). Unknown values are None."""
    cert = load(leaf_der)
    leaf = parse_leaf(leaf_der)
    oid = leaf.signature_algorithm_oid
    issuers, ocsp = _aia(cert)
    return {
        "version": cert.version.name,
        "serial_hex": leaf.serial_hex,
        "serial_decimal": str(cert.serial_number),
        "fingerprint_sha256": leaf.fingerprint_sha256,
        "public_key": {
            "type": leaf.public_key.type,
            "bits": leaf.public_key.bits,
            "curve": leaf.public_key.curve,
        },
        "signature_hash": leaf.signature_hash,
        "signature_algorithm_oid": oid,
        "signature_algorithm_name": _SIGNATURE_NAMES.get(oid),
        "not_before_utc": _iso(leaf.not_before_utc),
        "not_after_utc": _iso(leaf.not_after_utc),
        "san_dns": list(leaf.san_dns),
        "san_ip": list(leaf.san_ip),
        "aia_ca_issuers": issuers,
        "ocsp_urls": ocsp,
        "self_issued": leaf.self_issued,
        "presented_chain": [c.summary() for c in presented],
        "verified_chain": [c.summary() for c in verified],
    }


def pkcs7(chain: tuple[ChainCert, ...]) -> bytes:
    """Certificates-only PKCS#7 (DER, `.p7b`) for downloads; web has no `cryptography`."""
    certs = [x509.load_der_x509_certificate(c.der) for c in chain]
    return serialize_certificates(certs, serialization.Encoding.DER)


# -- custom CA upload -----------------------------------------------------------------

MAX_CUSTOM_CAS = 5
_PEM_MARKER = b"-----BEGIN CERTIFICATE-----"


def parse_ca_upload(data: bytes) -> tuple[ChainCert, ...]:
    """PEM (one or more certificates) or DER (one certificate) uploaded as a custom CA.

    Each certificate must be able to act as a trust anchor: a CA certificate
    (basicConstraints CA:TRUE) or a self-signed certificate (a server that uses one).
    Raises CertificateParseError with a user-facing reason.
    """
    # Never strip DER: its last bytes (the signature) may be whitespace values.
    if not data.strip():
        raise CertificateParseError("the file is empty")
    if _PEM_MARKER in data:
        try:
            certs = x509.load_pem_x509_certificates(data)
        except ValueError as exc:
            raise CertificateParseError("the PEM file has no valid certificate") from exc
        ders = [c.public_bytes(serialization.Encoding.DER) for c in certs]
    else:
        ders = [data]
    if len(ders) > MAX_CUSTOM_CAS:
        raise CertificateParseError(f"at most {MAX_CUSTOM_CAS} certificates per endpoint")
    chain = chain_certs(ders)
    for item in chain:
        cert = load(item.der)
        try:
            is_ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
        except x509.ExtensionNotFound:
            is_ca = False
        if not is_ca and cert.subject != cert.issuer:
            raise CertificateParseError(
                f"{item.subject} is neither a CA certificate nor self-signed"
            )
    return chain
