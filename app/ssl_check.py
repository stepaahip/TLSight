import socket
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

from cryptography import x509


@dataclass
class CertCheckResult:
    host: str
    port: int
    connect_ip: Optional[str]

    not_after: str          # строка приблизно як у OpenSSL
    expiry_utc: str         # ISO-формат (UTC)
    days_left: int

    subject: str
    issuer: str
    serial_number: Optional[str]
    san: list[str]


def _parse_not_after_to_utc(not_after_str: str) -> datetime:
    """
    Парсимо рядок виду: "Jun 15 12:00:00 2026 GMT"
    і робимо timezone-aware datetime в UTC.
    """
    dt = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z")
    return dt.replace(tzinfo=timezone.utc)


def _name_tuple_to_string(name) -> str:
    """
    subject/issuer від ssl.getpeercert() приходить як вкладені tuple.
    Перетворюємо це у читабельний рядок: "commonName=..., organizationName=..."
    """
    parts = []
    for rdn in name:
        for (key, value) in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts)


def _x509_name_to_string(name: x509.Name) -> str:
    """
    Аналогічно, але для cryptography.x509.Name.
    """
    parts = []
    for attr in name:
        # attr.oid._name зазвичай дає "commonName", "organizationName", ...
        oid_name = attr.oid._name or attr.oid.dotted_string
        parts.append(f"{oid_name}={attr.value}")
    return ", ".join(parts)


def _get_cert_info_from_der(der_bytes: bytes):
    """
    Парсимо DER-сертифікат (байти) через cryptography і витягуємо:
    - not_after_str (рядок "Jun 15 12:00:00 2026 GMT")
    - expiry_dt (datetime UTC)
    - subject, issuer (рядки)
    - serial_number (hex)
    - san (список DNS імен)
    """
    cert = x509.load_der_x509_certificate(der_bytes)

    # Новіші версії cryptography рекомендують ці поля з UTC
    if hasattr(cert, "not_valid_after_utc"):
        expiry_dt = cert.not_valid_after_utc
    else:
        expiry_dt = cert.not_valid_after
        if expiry_dt.tzinfo is None:
            expiry_dt = expiry_dt.replace(tzinfo=timezone.utc)

    # Робимо not_after_str у стилі OpenSSL
    not_after_str = expiry_dt.strftime("%b %d %H:%M:%S %Y GMT")

    subject = _x509_name_to_string(cert.subject)
    issuer = _x509_name_to_string(cert.issuer)

    serial_number = format(cert.serial_number, "x").upper()

    # SAN DNS
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        san = ext.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        san = []

    return not_after_str, expiry_dt, subject, issuer, serial_number, san


def check_ssl_cert(host: str, port: int = 443, connect_ip: Optional[str] = None, timeout: int = 10) -> CertCheckResult:
    """
    Основна функція перевірки SSL:
    - підключаємось до host або connect_ip
    - робимо TLS handshake з SNI = host
    - пробуємо взяти cert як dict (getpeercert())
    - якщо dict не містить notAfter, робимо fallback через DER + cryptography
    """
    target = connect_ip if connect_ip else host

    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    with socket.create_connection((target, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as ssock:
            cert_dict = ssock.getpeercert()
            der_bytes = ssock.getpeercert(binary_form=True)

    not_after_str = cert_dict.get("notAfter")

    if not not_after_str:
        # Fallback: dict порожній/без notAfter, але байти серта є
        if not der_bytes:
            raise RuntimeError("Server did not provide certificate data")

        not_after_str, expiry_dt, subject, issuer, serial_number, san = _get_cert_info_from_der(der_bytes)
    else:
        # Старий шлях (як було)
        expiry_dt = _parse_not_after_to_utc(not_after_str)
        subject = _name_tuple_to_string(cert_dict.get("subject", ()))
        issuer = _name_tuple_to_string(cert_dict.get("issuer", ()))

        san_raw = cert_dict.get("subjectAltName", [])
        san = [value for (kind, value) in san_raw if kind == "DNS"]

        serial_number = cert_dict.get("serialNumber")  # може бути None

    now_utc = datetime.now(timezone.utc)
    days_left = (expiry_dt - now_utc).days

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
