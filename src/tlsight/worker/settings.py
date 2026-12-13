"""Settings page (roadmap D52): values set in the UI override the worker's environment.

The environment (`.env`) gives the defaults; a row in `ui_settings` overrides the variable of the
same name. The effective configuration is built by the startup loader,
`load_worker_config({**env, **overrides})`, so a UI value is validated exactly like an
environment value. SMTP connection settings (host, port, TLS, user, password file) are not
editable: they stay in `.env` and the secret file.

The worker publishes the effective values and their source to `worker_status.settings_json`;
web reads that row (it never sees the worker's environment).
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping
from typing import Any

from tlsight.common.config import SETTINGS_KEYS, ConfigError, WorkerConfig, load_worker_config

KEYS = SETTINGS_KEYS  # editable keys, in page order


def load(conn: sqlite3.Connection) -> dict[str, str]:
    """Stored overrides. Keys that are no longer editable are ignored."""
    rows = conn.execute("SELECT key, value FROM ui_settings").fetchall()
    return {key: value for key, value in rows if key in KEYS}


def save(conn: sqlite3.Connection, changes: Mapping[str, str | None], now: str) -> None:
    """Store new values; None removes the override (the environment value applies again)."""
    for key, value in changes.items():
        if key not in KEYS:
            raise ValueError(f"not an editable setting: {key}")
        if value is None:
            conn.execute("DELETE FROM ui_settings WHERE key = ?", (key,))
        else:
            conn.execute(
                "INSERT INTO ui_settings (key, value, updated_at) VALUES (?, ?, ?)"
                " ON CONFLICT (key) DO UPDATE SET value = excluded.value,"
                " updated_at = excluded.updated_at",
                (key, value, now),
            )


def build(env: Mapping[str, str], overrides: Mapping[str, str]) -> WorkerConfig:
    """The effective configuration. Raises ConfigError like the startup loader."""
    return load_worker_config({**env, **overrides})


def error_text(exc: ConfigError) -> str:
    """ConfigError without its "invalid configuration:" header, one problem per line."""
    lines = str(exc).splitlines()
    return "\n".join(line.strip() for line in lines[1:]) or str(exc)


def values(config: WorkerConfig) -> dict[str, str | None]:
    """Editable values in their environment-variable form; None when not set."""
    return {
        "THEME": config.theme,
        "CHECK_INTERVAL_SECONDS": str(config.check_interval_seconds),
        "CHECK_RETENTION_DAYS": str(config.check_retention_days),
        "EMAIL_ALERTS": "on" if config.email_alerts_switch else "off",
        "SMTP_FROM": config.smtp.mail_from,
        "ALERT_TO": ", ".join(config.smtp.alert_to) or None,
        "ALERT_THRESHOLDS_DAYS": ", ".join(str(d) for d in config.alert_thresholds_days),
        "LOG_LEVEL": config.log.level,
    }


def changes(old: WorkerConfig, new: WorkerConfig) -> dict[str, tuple[str | None, str | None]]:
    """Keys whose effective value differs: key -> (old, new)."""
    before, after = values(old), values(new)
    return {key: (before[key], after[key]) for key in KEYS if before[key] != after[key]}


def describe(
    env: Mapping[str, str],
    env_config: WorkerConfig,
    config: WorkerConfig,
    overrides: Mapping[str, str],
    error: str | None = None,
) -> dict[str, Any]:
    """What the Settings page shows: per key the value, its source (ui, env, default) and
    the value a reset gives with its source; the SMTP connection (no password); the email
    state; why stored values were not applied at startup."""
    current, base = values(config), values(env_config)
    items = {}
    for key in KEYS:
        if key in overrides:
            source = "ui"
        elif (env.get(key) or "").strip():
            source = "env"
        else:
            source = "default"
        items[key] = {
            "value": current[key],
            "source": source,
            # What a reset gives, and where that comes from.
            "env_value": base[key],
            "env_source": "env" if (env.get(key) or "").strip() else "default",
        }
    smtp = config.smtp
    return {
        "values": items,
        "smtp": {
            "host": smtp.host,
            "port": smtp.port,
            "tls": smtp.tls,
            "user": smtp.user,
            "password_set": smtp.password_set,  # whether, never the password
        },
        "email_alerts": config.email_alerts_state(),
        "error": error,
    }


def to_json(description: Mapping[str, Any]) -> str:
    return json.dumps(description, ensure_ascii=False, separators=(",", ":"))
