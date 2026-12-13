"""Short display names from RFC 4514 distinguished names (as the worker stores them).

The main table shows the issuer as "Let's Encrypt R11" instead of the full DN (D53); the full
DN stays on the endpoint page and in the tooltip. Plain string parsing: web has no X.509 code.
"""

from __future__ import annotations

import re

_HEX_PAIR = re.compile(r"[0-9A-Fa-f]{2}")


def _split(text: str, sep: str) -> list[str]:
    """Split on `sep` not escaped with a backslash; the escapes are kept."""
    parts, current, i = [], [], 0
    while i < len(text):
        char = text[i]
        if char == "\\" and i + 1 < len(text):
            current.append(text[i : i + 2])
            i += 2
            continue
        if char == sep:
            parts.append("".join(current))
            current = []
        else:
            current.append(char)
        i += 1
    parts.append("".join(current))
    return parts


def _unescape(value: str) -> str:
    out, raw, i = [], bytearray(), 0

    def flush() -> None:
        if raw:
            out.append(raw.decode("utf-8", "replace"))
            raw.clear()

    while i < len(value):
        if value[i] == "\\" and _HEX_PAIR.fullmatch(value[i + 1 : i + 3]):
            raw.append(int(value[i + 1 : i + 3], 16))
            i += 3
            continue
        flush()
        if value[i] == "\\" and i + 1 < len(value):
            out.append(value[i + 1])
            i += 2
        else:
            out.append(value[i])
            i += 1
    flush()
    return "".join(out)


def attributes(dn: str) -> dict[str, str]:
    """First value of each attribute type (upper case), e.g. {"CN": "R11", "O": "..."}."""
    found: dict[str, str] = {}
    for rdn in _split(dn, ","):
        for pair in _split(rdn, "+"):
            name, eq, value = pair.partition("=")
            if eq:
                found.setdefault(name.strip().upper(), _unescape(value.strip()))
    return found


def short_name(dn: str | None) -> str | None:
    """Organization and common name, without repeating the organization: "Let's Encrypt R11",
    "DigiCert Global G2 TLS RSA SHA256 2020 CA1". Falls back to the full DN."""
    if not dn:
        return None
    attrs = attributes(dn)
    cn, org = attrs.get("CN"), attrs.get("O")
    if cn and org:
        first_word = org.split()[0].lower() if org.split() else ""
        return cn if first_word and first_word in cn.lower() else f"{org} {cn}"
    return cn or org or dn
