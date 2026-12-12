"""Certificate downloads built with the standard library (web has no `cryptography`, D13).

PEM is base64 of the DER stored by the worker; PKCS#7 is built by the worker and stored per
chain; the ZIP bundles every format. File names: host (unsafe characters replaced), what it
is, and the first 8 hex digits of the fingerprint.
"""

from __future__ import annotations

import base64
import io
import re
import zipfile
from datetime import datetime

_UNSAFE = re.compile(r"[^a-z0-9.-]+")
FINGERPRINT_RE = re.compile(r"^[0-9A-F]{64}$")


def pem(der: bytes) -> bytes:
    body = base64.encodebytes(der).replace(b"\n", b"")
    lines = [body[i : i + 64] for i in range(0, len(body), 64)]
    return b"-----BEGIN CERTIFICATE-----\n" + b"\n".join(lines) + b"\n-----END CERTIFICATE-----\n"


def safe_name(host: str) -> str:
    return _UNSAFE.sub("_", host.lower()).strip("._") or "endpoint"


def cert_name(host: str, position: int, fingerprint: str) -> str:
    role = "leaf" if position == 0 else f"ca{position}"
    return f"{safe_name(host)}-{role}-{fingerprint[:8]}"


def chain_zip(
    host: str, kind: str, chain: list[tuple[str, bytes]], p7b: bytes | None, when: datetime
) -> bytes:
    """Each certificate as PEM and DER, the PEM bundle and the PKCS#7 file."""
    out = io.BytesIO()
    stamp = (when.year, when.month, when.day, when.hour, when.minute, when.second)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:

        def add(name: str, data: bytes) -> None:
            archive.writestr(zipfile.ZipInfo(name, date_time=stamp), data, zipfile.ZIP_DEFLATED)

        for position, (fingerprint, der) in enumerate(chain):
            name = cert_name(host, position, fingerprint)
            add(f"{name}.pem", pem(der))
            add(f"{name}.cer", der)
        add(f"{safe_name(host)}-{kind}-fullchain.pem", b"".join(pem(der) for _, der in chain))
        if p7b is not None:
            add(f"{safe_name(host)}-{kind}.p7b", p7b)
    return out.getvalue()
