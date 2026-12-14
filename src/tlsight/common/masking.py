"""Mask secrets in text before it is logged or returned (architecture, "Security model").

Masks values of secret-looking names (`password=...`, `"token": "..."`) and credentials in URLs
(`smtp://user:pass@host`). It is a safety net: code must not pass secrets to logs at all.
"""

from __future__ import annotations

import logging
import re

MASK = "***"

# A regex of secret-looking names, not a password.
_SECRET_NAME = (
    r"[\w.-]*(?:password|passwd|pwd|token|secret|api[_-]?key|private[_-]?key|auth)[\w.-]*"  # noqa: S105
)

# name=value, name: value, "name": "value" (value up to whitespace, quote, comma, ;, &)
_NAME_VALUE = re.compile(
    rf"""(?P<name>["']?{_SECRET_NAME}["']?\s*[:=]\s*)(?P<quote>["']?)(?P<value>[^\s"',;&}}]+)""",
    re.IGNORECASE,
)
# scheme://user:password@host
_URL_CREDENTIALS = re.compile(
    r"(?P<scheme>[a-z][a-z0-9+.-]*://)(?P<user>[^\s:/@]+):[^\s@/]+@", re.I
)


def mask_secrets(text: str) -> str:
    text = _URL_CREDENTIALS.sub(rf"\g<scheme>\g<user>:{MASK}@", text)
    return _NAME_VALUE.sub(rf"\g<name>\g<quote>{MASK}", text)


class SecretMaskingFilter(logging.Filter):
    """Masks the formatted message and exception text of every record."""

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        masked = mask_secrets(message)
        if masked != message:
            record.msg, record.args = masked, None
        if record.exc_info and not record.exc_text:
            record.exc_text = logging.Formatter().formatException(record.exc_info)
        if record.exc_text:
            record.exc_text = mask_secrets(record.exc_text)
        return True
