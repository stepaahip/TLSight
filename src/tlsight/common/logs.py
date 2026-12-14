"""Logging setup for web and worker (architecture, "Logging").

Every line goes to a rotated file in the component's log directory **and** to stdout, in the
same format. Rotation in the application is safe only with one writing process per file:
call this in the process that writes (worker process; the single Gunicorn worker).
A missing or read-only log directory stops the process (no silent stdout-only mode).
"""

from __future__ import annotations

import logging
import os
import sys
import time
from logging.handlers import RotatingFileHandler
from typing import TextIO

from tlsight.common.config import LogConfig
from tlsight.common.masking import SecretMaskingFilter
from tlsight.common.version import BuildInfo

FORMAT = "%(asctime)s %(levelname)s %(name)s %(message)s"
DATE_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
FILE_MODE = 0o640


class LogSetupError(RuntimeError):
    """The log directory or file cannot be written."""


class _UtcFormatter(logging.Formatter):
    converter = time.gmtime


class _RotatingFileHandler(RotatingFileHandler):
    """RotatingFileHandler that creates files with mode 0640 regardless of the umask."""

    def _open(self) -> TextIO:
        fd = os.open(self.baseFilename, os.O_WRONLY | os.O_CREAT | os.O_APPEND, FILE_MODE)
        return os.fdopen(fd, "a", encoding=self.encoding, errors=self.errors)


def setup_logging(
    config: LogConfig, file_name: str, *, stream: TextIO | None = None
) -> logging.Logger:
    """Configure the root logger: rotated file + stdout. Raises LogSetupError."""
    if not os.path.isdir(config.dir):
        raise LogSetupError(f"log directory {config.dir} does not exist")
    if not os.access(config.dir, os.W_OK | os.X_OK):
        raise LogSetupError(f"log directory {config.dir} is not writable by uid {os.getuid()}")

    formatter = _UtcFormatter(FORMAT, DATE_FORMAT)
    masking = SecretMaskingFilter()
    path = os.path.join(config.dir, file_name)
    try:
        file_handler = _RotatingFileHandler(
            path, maxBytes=config.max_bytes, backupCount=config.backup_count, encoding="utf-8"
        )
    except OSError as exc:
        raise LogSetupError(f"cannot open {path}: {exc.strerror}") from exc
    stream_handler = logging.StreamHandler(stream or sys.stdout)

    root = logging.getLogger()
    for handler in list(root.handlers):
        root.removeHandler(handler)
        handler.close()
    for handler in (file_handler, stream_handler):
        handler.setFormatter(formatter)
        handler.addFilter(masking)
        root.addHandler(handler)
    root.setLevel(config.level)
    return root


def set_log_level(level: str, logger: logging.Logger, source: str) -> bool:
    """Change the root level at run time (Settings page); False when it is unchanged.

    The change is logged as WARNING at the more verbose of the two levels, so the line is
    written whichever way the level moves.
    """
    root = logging.getLogger()
    new = logging.getLevelNamesMapping()[level]
    if new == root.level:
        return False
    old = logging.getLevelName(root.level)

    def note() -> None:
        logger.warning("event=log_level_changed old=%s new=%s source=%s", old, level, source)

    if new > root.level:
        note()
        root.setLevel(new)
    else:
        root.setLevel(new)
        note()
    return True


ACCESS_LOGGER = "tlsight.access"


def setup_access_log(
    config: LogConfig, file_name: str = "access.log", *, stream: TextIO | None = None
) -> logging.Logger:
    """Web access log: its own rotated file + stdout, not repeated in app.log.

    Written by the Flask app in the single Gunicorn worker (Gunicorn's own access log is
    off: it cannot rotate). Raises LogSetupError.
    """
    path = os.path.join(config.dir, file_name)
    try:
        file_handler = _RotatingFileHandler(
            path, maxBytes=config.max_bytes, backupCount=config.backup_count, encoding="utf-8"
        )
    except OSError as exc:
        raise LogSetupError(f"cannot open {path}: {exc.strerror}") from exc
    formatter = _UtcFormatter(FORMAT, DATE_FORMAT)
    masking = SecretMaskingFilter()
    logger = logging.getLogger(ACCESS_LOGGER)
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()
    for handler in (file_handler, logging.StreamHandler(stream or sys.stdout)):
        handler.setFormatter(formatter)
        handler.addFilter(masking)
        logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    return logger


def log_startup(logger: logging.Logger, component: str, build: BuildInfo) -> None:
    """First log line: component, version, commit, build date (architecture, "Logging")."""
    logger.info(
        "event=start component=%s version=%s commit=%s build_date=%s",
        component,
        build.version,
        build.commit or "unknown",
        build.build_date or "unknown",
    )
