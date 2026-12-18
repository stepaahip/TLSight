"""Configuration from environment variables, validated at startup (docs/configuration.md).

Every value is parsed and checked once; an invalid value stops the process with a clear
message (fail fast). Empty variables count as unset (Compose `${VAR:-}` yields ""). Secrets are
never read here: only the path of the SMTP password file is configured; the worker's mailer
reads the file when it sends.
"""

from __future__ import annotations

import ipaddress
import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from pathlib import PurePosixPath
from typing import Literal

type Network = ipaddress.IPv4Network | ipaddress.IPv6Network
type SmtpTls = Literal["starttls", "ssl"]

LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR")
THEMES = ("system", "light", "dark")
# Variables that the Settings page may override, in page order. The worker
# validates a new value with the same loader as the environment.
SETTINGS_KEYS = (
    "THEME",
    "CHECK_INTERVAL_SECONDS",
    "CHECK_RETENTION_DAYS",
    "EMAIL_ALERTS",
    "SMTP_FROM",
    "ALERT_TO",
    "ALERT_THRESHOLDS_DAYS",
    "LOG_LEVEL",
)
MAX_SETTING_CHARS = 1024  # also the CHECK in migration 005
DEFAULT_TRUSTED_HOSTS = ("127.0.0.1", "localhost", "[::1]")
DEFAULT_ALLOWED_PORTS = (443, 8443)
DEFAULT_ALERT_THRESHOLDS_DAYS = (30, 14, 7, 1)
# Compose network subnets; Compose passes the same values to the worker.
# Defaults of APP_SUBNET, FRONTEND_SUBNET and EGRESS_SUBNET in docker-compose.yml.
DEFAULT_DOCKER_SUBNETS = ("192.168.250.0/24", "192.168.251.0/24", "192.168.252.0/24")  # NOSONAR
# Path of the Docker secret file, not a secret itself.
DEFAULT_SMTP_PASSWORD_FILE = "/run/secrets/smtp_password"  # noqa: S105
# No plain-text mode: alerts and the SMTP password always travel over TLS.
SMTP_TLS_MODES: tuple[SmtpTls, ...] = ("starttls", "ssl")


class ConfigError(ValueError):
    """One or more environment variables are invalid."""


class _Env:
    """Reads variables and collects every error, so one run reports all of them."""

    def __init__(self, env: Mapping[str, str]) -> None:
        self._env = env
        self.errors: list[str] = []

    def raw(self, name: str) -> str | None:
        value = self._env.get(name)
        if value is None:
            return None
        value = value.strip()
        return value or None

    def text(self, name: str, default: str | None = None) -> str | None:
        value = self.raw(name)
        return default if value is None else value

    def int(self, name: str, default: int, *, minimum: int, maximum: int) -> int:
        value = self.raw(name)
        if value is None:
            return default
        try:
            number = int(value, 10)
        except ValueError:
            self.errors.append(f"{name}: not an integer: {value!r}")
            return default
        if not minimum <= number <= maximum:
            self.errors.append(f"{name}: {number} is outside {minimum}..{maximum}")
            return default
        return number

    def choice[T: str](self, name: str, default: T, choices: tuple[T, ...]) -> T:
        value = self.raw(name)
        if value is None:
            return default
        for choice in choices:
            if value.lower() == choice.lower():
                return choice
        self.errors.append(f"{name}: {value!r} is not one of {', '.join(choices)}")
        return default

    def csv[T](self, name: str, default: tuple[T, ...], parse: Callable[[str], T]) -> tuple[T, ...]:
        value = self.raw(name)
        if value is None:
            return default
        items: list[T] = []
        for part in value.split(","):
            part = part.strip()
            if not part:
                continue
            try:
                items.append(parse(part))
            except ValueError as exc:
                self.errors.append(f"{name}: {exc}")
        return tuple(items)

    def abs_path(self, name: str, default: str) -> str:
        value = self.text(name, default) or default
        if not PurePosixPath(value).is_absolute():
            self.errors.append(f"{name}: must be an absolute path: {value!r}")
            return default
        return value


def _port(text: str) -> int:
    try:
        port = int(text, 10)
    except ValueError:
        raise ValueError(f"not a port: {text!r}") from None
    if not 1 <= port <= 65535:
        raise ValueError(f"port {port} is outside 1..65535")
    return port


def _threshold(text: str) -> int:
    try:
        days = int(text, 10)
    except ValueError:
        raise ValueError(f"not a number of days: {text!r}") from None
    if not 1 <= days <= 365:
        raise ValueError(f"threshold {days} is outside 1..365")
    return days


def _private_network(text: str) -> Network:
    """A network that may be opened as a check target."""
    try:
        network = ipaddress.ip_network(text, strict=True)
    except ValueError as exc:
        raise ValueError(f"not a network in CIDR form: {text!r} ({exc})") from None
    if network.is_loopback or network.is_link_local or network.is_multicast:
        raise ValueError(f"{network} is loopback, link-local or multicast: never allowed")
    if network.is_unspecified or network.is_reserved:
        raise ValueError(f"{network} is unspecified or reserved: never allowed")
    if not network.is_private:
        raise ValueError(f"{network} is not a private network; public targets need no opt-in")
    return network


def _docker_subnet(text: str) -> Network:
    try:
        return ipaddress.ip_network(text, strict=True)
    except ValueError as exc:
        raise ValueError(f"not a network in CIDR form: {text!r} ({exc})") from None


def _has_password(path: str) -> bool:
    """The password file is readable and not empty (the worker's own view; never logged)."""
    try:
        with open(path, encoding="utf-8") as f:
            return bool(f.read(4096).strip())
    except OSError, UnicodeDecodeError:
        return False


def _email(text: str) -> str:
    local, at, domain = text.partition("@")
    if not at or not local or "." not in domain or any(c.isspace() for c in text):
        raise ValueError(f"not an email address: {text!r}")
    return text


@dataclass(frozen=True, slots=True)
class LogConfig:
    dir: str = "/logs"
    level: str = "INFO"
    max_bytes: int = 10 * 1024 * 1024
    backup_count: int = 5


@dataclass(frozen=True, slots=True)
class SmtpConfig:
    host: str | None = None
    port: int = 587
    tls: SmtpTls = "starttls"
    user: str | None = None
    password_file: str = DEFAULT_SMTP_PASSWORD_FILE
    mail_from: str | None = None
    alert_to: tuple[str, ...] = ()
    timeout_seconds: int = 15
    # With SMTP_USER: the password file has a password (checked by the worker's loader; the
    # tool `docker compose run --rm smtp-password` sets it).
    password_set: bool = True

    @property
    def enabled(self) -> bool:
        return bool(self.host and self.mail_from and self.alert_to)


@dataclass(frozen=True, slots=True)
class WebConfig:
    db_path: str = "/data/app.db"
    ipc_dir: str = "/ipc"
    log: LogConfig = field(default_factory=LogConfig)
    worker_log_dir: str = "/logs-worker"  # the worker's log volume, read-only (log viewer)
    trusted_hosts: tuple[str, ...] = DEFAULT_TRUSTED_HOSTS
    max_pending_requests: int = 20


@dataclass(frozen=True, slots=True)
class WorkerConfig:
    db_path: str = "/data/app.db"
    ipc_dir: str = "/ipc"
    log: LogConfig = field(default_factory=LogConfig)
    check_interval_seconds: int = 43200  # 12 hours
    run_on_startup: bool = True
    connect_timeout_seconds: int = 5
    handshake_timeout_seconds: int = 5
    allowed_ports: tuple[int, ...] = DEFAULT_ALLOWED_PORTS
    allowed_private_networks: tuple[Network, ...] = ()
    request_ttl_seconds: int = 60
    result_ttl_seconds: int = 120
    max_pending_requests: int = 20
    max_endpoints: int = 1000
    check_retention_days: int = 365
    docker_subnets: tuple[Network, ...] = ()
    alert_thresholds_days: tuple[int, ...] = DEFAULT_ALERT_THRESHOLDS_DAYS
    alert_error_after_failures: int = 3
    smtp: SmtpConfig = field(default_factory=SmtpConfig)
    email_alerts_switch: bool = False  # EMAIL_ALERTS=on|off (default off): opt-in, keeps SMTP
    theme: str = "system"  # UI colour theme; the worker publishes it for web

    @property
    def email_alerts(self) -> bool:
        """Alert emails are sent: switched on, SMTP configured and, with a login, a password."""
        return self.email_alerts_state() == "on"

    def email_alerts_state(self) -> str:
        """Why alert emails are on or off, for the startup log."""
        if not self.email_alerts_switch:
            return "off reason=EMAIL_ALERTS=off"
        if not self.smtp.host:
            return "off reason=SMTP_HOST_not_set"
        if not self.smtp.mail_from:
            return "off reason=SMTP_FROM_not_set"
        if not self.smtp.alert_to:
            return "off reason=ALERT_TO_not_set"
        if self.smtp.user and not self.smtp.password_set:
            return "off reason=SMTP_password_not_set"
        return "on"

    def startup_warnings(self) -> list[str]:
        """Less safe options in use, logged as WARNING at startup."""
        warnings = []
        if self.allowed_private_networks:
            nets = ", ".join(str(n) for n in self.allowed_private_networks)
            warnings.append(f"ALLOWED_PRIVATE_NETWORKS is set: checks may reach {nets}")
        if self.smtp.host and not self.smtp.enabled:
            # Not an error: sender and recipients may be set on the Settings page.
            warnings.append(
                "SMTP_HOST is set but SMTP_FROM or ALERT_TO is not: email alerts are off"
                " until both are set (.env or the Settings page)"
            )
        return warnings


def _log_config(e: _Env) -> LogConfig:
    return LogConfig(
        dir=e.abs_path("LOG_DIR", "/logs"),
        level=e.choice("LOG_LEVEL", "INFO", LOG_LEVELS),
        max_bytes=e.int("LOG_MAX_BYTES", 10 * 1024 * 1024, minimum=64 * 1024, maximum=1 << 30),
        backup_count=e.int("LOG_BACKUP_COUNT", 5, minimum=1, maximum=100),
    )


def _bool(e: _Env, name: str, default: bool) -> bool:
    value = e.raw(name)
    if value is None:
        return default
    if value.lower() in ("1", "true", "yes", "on"):
        return True
    if value.lower() in ("0", "false", "no", "off"):
        return False
    e.errors.append(f"{name}: not a boolean (true/false): {value!r}")
    return default


def _single[T](e: _Env, name: str, parse: Callable[[str], T]) -> T | None:
    value = e.raw(name)
    if value is None:
        return None
    try:
        return parse(value)
    except ValueError as exc:
        e.errors.append(f"{name}: {exc}")
        return None


def _raise_if_errors(e: _Env) -> None:
    if e.errors:
        raise ConfigError("invalid configuration:\n  " + "\n  ".join(e.errors))


def load_web_config(env: Mapping[str, str] | None = None) -> WebConfig:
    e = _Env(os.environ if env is None else env)
    config = WebConfig(
        db_path=e.abs_path("DB_PATH", "/data/app.db"),
        ipc_dir=e.abs_path("IPC_DIR", "/ipc"),
        log=_log_config(e),
        worker_log_dir=e.abs_path("WORKER_LOG_DIR", "/logs-worker"),
        trusted_hosts=e.csv("TRUSTED_HOSTS", DEFAULT_TRUSTED_HOSTS, str.lower),
        max_pending_requests=e.int("MAX_PENDING_REQUESTS", 20, minimum=1, maximum=1000),
    )
    if not config.trusted_hosts:
        e.errors.append("TRUSTED_HOSTS: at least one host is required")
    _raise_if_errors(e)
    return config


def _smtp_tls(e: _Env) -> SmtpTls:
    if (e.raw("SMTP_TLS") or "").lower() == "none":
        e.errors.append(
            "SMTP_TLS: 'none' is not supported: alerts and the SMTP password would be sent"
            " in clear text; use starttls (port 587) or ssl (port 465)"
        )
        return "starttls"
    return e.choice("SMTP_TLS", "starttls", SMTP_TLS_MODES)


def load_worker_config(env: Mapping[str, str] | None = None) -> WorkerConfig:
    e = _Env(os.environ if env is None else env)

    smtp_port = e.int("SMTP_PORT", 587, minimum=1, maximum=65535)
    smtp = SmtpConfig(
        host=e.text("SMTP_HOST"),
        port=smtp_port,
        tls=_smtp_tls(e),
        user=e.text("SMTP_USER"),
        password_file=e.abs_path("SMTP_PASSWORD_FILE", DEFAULT_SMTP_PASSWORD_FILE),
        mail_from=_single(e, "SMTP_FROM", _email),
        alert_to=e.csv("ALERT_TO", (), _email),
        timeout_seconds=e.int("SMTP_TIMEOUT_SECONDS", 15, minimum=1, maximum=120),
    )
    if smtp.user:
        smtp = replace(smtp, password_set=_has_password(smtp.password_file))

    thresholds = e.csv("ALERT_THRESHOLDS_DAYS", DEFAULT_ALERT_THRESHOLDS_DAYS, _threshold)
    if not thresholds:
        e.errors.append("ALERT_THRESHOLDS_DAYS: at least one threshold is required")

    ports = e.csv("ALLOWED_PORTS", DEFAULT_ALLOWED_PORTS, _port)
    if not ports:
        e.errors.append("ALLOWED_PORTS: at least one port is required")

    allowed_private = e.csv("ALLOWED_PRIVATE_NETWORKS", (), _private_network)
    docker_subnets = e.csv(
        "DOCKER_SUBNETS", tuple(map(_docker_subnet, DEFAULT_DOCKER_SUBNETS)), _docker_subnet
    )
    for allowed in allowed_private:
        for subnet in docker_subnets:
            if allowed.version == subnet.version and allowed.overlaps(subnet):
                e.errors.append(
                    f"ALLOWED_PRIVATE_NETWORKS: {allowed} overlaps the Compose network {subnet}"
                    " (DOCKER_SUBNETS): checks could reach the app's own containers"
                )

    config = WorkerConfig(
        db_path=e.abs_path("DB_PATH", "/data/app.db"),
        ipc_dir=e.abs_path("IPC_DIR", "/ipc"),
        log=_log_config(e),
        check_interval_seconds=e.int(
            "CHECK_INTERVAL_SECONDS", 43200, minimum=60, maximum=7 * 86400
        ),
        run_on_startup=_bool(e, "RUN_ON_STARTUP", True),
        connect_timeout_seconds=e.int("CONNECT_TIMEOUT_SECONDS", 5, minimum=1, maximum=60),
        handshake_timeout_seconds=e.int("HANDSHAKE_TIMEOUT_SECONDS", 5, minimum=1, maximum=60),
        allowed_ports=tuple(sorted(set(ports))),
        allowed_private_networks=allowed_private,
        request_ttl_seconds=e.int("REQUEST_TTL_SECONDS", 60, minimum=5, maximum=3600),
        result_ttl_seconds=e.int("RESULT_TTL_SECONDS", 120, minimum=5, maximum=3600),
        max_pending_requests=e.int("MAX_PENDING_REQUESTS", 20, minimum=1, maximum=1000),
        max_endpoints=e.int("MAX_ENDPOINTS", 1000, minimum=1, maximum=100_000),
        check_retention_days=e.int("CHECK_RETENTION_DAYS", 365, minimum=7, maximum=3650),
        docker_subnets=docker_subnets,
        alert_thresholds_days=tuple(sorted(set(thresholds), reverse=True)),
        alert_error_after_failures=e.int("ALERT_ERROR_AFTER_FAILURES", 3, minimum=1, maximum=100),
        smtp=smtp,
        email_alerts_switch=e.choice("EMAIL_ALERTS", "off", ("on", "off")) == "on",
        theme=e.choice("THEME", "system", THEMES),
    )
    _raise_if_errors(e)
    return config
