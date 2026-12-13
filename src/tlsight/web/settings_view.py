"""Settings page fields (roadmap D52). The worker owns the values and validates them; this
module only describes how the page shows them. Values travel in their environment-variable
form (CHECK_INTERVAL_SECONDS in seconds); the page shows the interval in hours."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from tlsight.common.config import LOG_LEVELS, THEMES


@dataclass(frozen=True, slots=True)
class Field:
    key: str
    label: str
    kind: str  # select | hours | number | email | emails | text
    help: str
    options: tuple[str, ...] = ()
    minimum: int | None = None
    maximum: int | None = None
    unit: str = ""


FIELDS = {
    "THEME": Field("THEME", "Theme", "select", "System follows the browser.", THEMES),
    "CHECK_INTERVAL_SECONDS": Field(
        "CHECK_INTERVAL_SECONDS",
        "Check interval",
        "hours",
        "How often every endpoint is checked; a change applies to the current wait.",
        minimum=1,
        maximum=168,
        unit="hours",
    ),
    "CHECK_RETENTION_DAYS": Field(
        "CHECK_RETENTION_DAYS",
        "History retention",
        "number",
        "Older checks are deleted; the latest check of each endpoint is always kept.",
        minimum=7,
        maximum=3650,
        unit="days",
    ),
    "EMAIL_ALERTS": Field(
        "EMAIL_ALERTS",
        "Email alerts switch",
        "select",
        "Off by default. On sends alert emails, but only when SMTP is set up below; off pauses"
        " them (the alert state still advances).",
        ("on", "off"),
    ),
    "SMTP_FROM": Field("SMTP_FROM", "Sender", "email", "The From address of alert emails."),
    "ALERT_TO": Field("ALERT_TO", "Recipients", "emails", "Comma-separated email addresses."),
    "ALERT_THRESHOLDS_DAYS": Field(
        "ALERT_THRESHOLDS_DAYS",
        "Alert thresholds",
        "text",
        "Days before expiry, comma-separated, 1-365 each.",
    ),
    "LOG_LEVEL": Field(
        "LOG_LEVEL",
        "Log level",
        "select",
        "Web and worker; applies at once. Lines written while a container starts use .env.",
        LOG_LEVELS,
    ),
}

SECTIONS = (
    ("Appearance", ("THEME",)),
    ("Checks", ("CHECK_INTERVAL_SECONDS", "CHECK_RETENTION_DAYS")),
    ("Email alerts", ("EMAIL_ALERTS", "SMTP_FROM", "ALERT_TO", "ALERT_THRESHOLDS_DAYS")),
    ("Logging", ("LOG_LEVEL",)),
)

SOURCES = {"ui": "set here", "env": "from .env", "default": "default"}

EMAIL_STATES = {
    "on": "on",
    "off reason=EMAIL_ALERTS=off": "off: switched off above",
    "off reason=SMTP_HOST_not_set": "off: SMTP_HOST is not set in .env",
    "off reason=SMTP_FROM_not_set": "off: set the sender above",
    "off reason=ALERT_TO_not_set": "off: set the recipients above",
    "off reason=SMTP_password_not_set": "off: SMTP_USER is set but the password is not"
    " (docker compose run --rm smtp-password)",
}


def _hours(seconds: str | None) -> str | None:
    if seconds is None or not seconds.isdigit():
        return seconds
    hours = int(seconds) / 3600
    return str(int(hours)) if hours.is_integer() else f"{hours:.2f}".rstrip("0")


def shown(field: Field, value: str | None) -> str:
    """A value as the page shows it ("" when not set)."""
    if value is None:
        return ""
    if field.kind == "hours":
        return _hours(value) or ""
    return value


def sections(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Page sections with one row per field: value, source, the value a reset gives."""
    values = data.get("values", {})
    result = []
    for title, keys in SECTIONS:
        rows = []
        for key in keys:
            field = FIELDS[key]
            item = values.get(key) if isinstance(values.get(key), dict) else {}
            source = item.get("source")
            rows.append(
                {
                    "field": field,
                    "value": shown(field, item.get("value")),
                    "source": source,
                    "source_label": SOURCES.get(source, "unknown"),
                    "env_value": shown(field, item.get("env_value")),
                    "env_source": SOURCES.get(item.get("env_source"), "unknown"),
                    # Reset only to a value set in .env: without one it would fall back to
                    # the default or to nothing (e.g. no recipients); change the value instead.
                    "resettable": source == "ui" and item.get("env_source") == "env",
                }
            )
        result.append({"title": title, "rows": rows})
    return result


def theme(data: dict[str, Any] | None) -> str:
    item = (data or {}).get("values", {}).get("THEME")
    value = item.get("value") if isinstance(item, dict) else None
    return value if value in THEMES else "system"


def email_state(state: str | None) -> str:
    return EMAIL_STATES.get(state or "", "unknown")
