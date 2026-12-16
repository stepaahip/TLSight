"""Worker process: `python -m tlsight.worker`.

Startup: config → logging → first log line → migrations → worker_status → Settings page values
on top of the environment → warnings.
Loop (no APScheduler, architecture, "Overview"): every second touch the heartbeat file and process
request files (also between endpoints of a cycle); every CHECK_INTERVAL_SECONDS run a check
cycle; retry pending alerts.
SIGTERM/SIGINT: the current check finishes, then the process exits.
"""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import logging
import os
import signal
import sqlite3
import sys
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path

from tlsight.common.clock import to_iso, utc_now
from tlsight.common.config import ConfigError, WorkerConfig, load_worker_config
from tlsight.common.db import connect_rw
from tlsight.common.logs import LogSetupError, log_startup, set_log_level, setup_logging
from tlsight.common.version import BuildInfo, build_info
from tlsight.worker import mailer, secret, settings, store
from tlsight.worker.migrate import MigrationError, backup, migrate, restore
from tlsight.worker.requests import RequestProcessor
from tlsight.worker.service import Worker

log = logging.getLogger("tlsight.worker")

# /tmp is the container's private tmpfs (read-only root filesystem); the health check reads
# the file's age.
HEARTBEAT_FILE = Path("/tmp/worker-heartbeat")  # noqa: S108  # NOSONAR
TICK_SECONDS = 1.0
DB_HEARTBEAT_SECONDS = 30.0
ALERT_RETRY_SECONDS = 300.0
RETENTION_SECONDS = 86400.0  # old checks are deleted once a day, first right after start


def suspend_aware_clock() -> float:
    """Seconds that keep counting while the host sleeps (CLOCK_BOOTTIME on Linux).

    time.monotonic stops during suspend, so a cycle due during a laptop's sleep would be
    pushed back by the whole sleep time. This clock makes it run right after wake-up.
    """
    return time.clock_gettime(time.CLOCK_BOOTTIME)


class Loop:
    def __init__(
        self,
        worker: Worker,
        *,
        stop: threading.Event | None = None,
        clock: Callable[[], float] = suspend_aware_clock,
        heartbeat_file: Path = HEARTBEAT_FILE,
        process_requests: Callable[[], object] | None = None,
    ) -> None:
        self.worker = worker
        self.stop = stop or threading.Event()
        self.clock = clock
        self.heartbeat_file = heartbeat_file
        self.process_requests = process_requests or (lambda: None)
        now = clock()
        # The next cycle is computed from the current interval each tick, so a new interval
        # from the Settings page applies to the running wait.
        self.cycle_base = (
            now - worker.config.check_interval_seconds if worker.config.run_on_startup else now
        )
        self.next_db_heartbeat = now
        self.next_alert_retry = now + ALERT_RETRY_SECONDS
        self.next_retention = now
        self.backlog = False  # an unchecked endpoint was just checked: do not sleep

    @property
    def next_cycle(self) -> float:
        return self.cycle_base + self.worker.config.check_interval_seconds

    def _housekeeping(self) -> None:
        """Heartbeat file, DB heartbeat (throttled), request files and one new endpoint.

        Runs every tick and between endpoints of a cycle, so a long cycle stays healthy and
        UI requests are answered during it. Imported endpoints are checked one per call, so
        requests are never blocked behind a whole import.
        """
        now = self.clock()
        self.heartbeat_file.touch()
        if now >= self.next_db_heartbeat:
            with connect_rw(self.worker.config.db_path) as conn:
                store.record_heartbeat(conn, to_iso(utc_now()))
            self.next_db_heartbeat = now + DB_HEARTBEAT_SECONDS
        self.process_requests()
        # Queued manual checks first, then imported endpoints without a check.
        self.backlog = self.worker.check_queued() or self.worker.check_unchecked()

    def tick(self) -> None:
        now = self.clock()
        self._housekeeping()
        if now >= self.next_cycle:
            self.worker.run_cycle(self.stop, between=self._housekeeping)
            self.cycle_base = self.clock()
            self.next_alert_retry = self.clock() + ALERT_RETRY_SECONDS
        elif now >= self.next_alert_retry:
            self.worker.deliver_alerts()
            self.next_alert_retry = now + ALERT_RETRY_SECONDS
        if now >= self.next_retention:
            self.next_retention = now + RETENTION_SECONDS
            self.worker.delete_old_checks()

    def run(self) -> None:
        while not self.stop.is_set():
            try:
                self.tick()
            except Exception:
                # A bad tick (DB busy, disk full) must not kill the worker; it is logged and
                # retried on the next tick. The health check sees a stale heartbeat otherwise.
                log.exception("event=tick_failed")
                self.backlog = False
            self.stop.wait(0 if self.backlog else TICK_SECONDS)


class AlreadyRunning(Exception):
    """Another worker process holds the lock on this database."""


@contextlib.contextmanager
def worker_lock(db_path: str) -> Iterator[None]:
    """Exclusive lock next to the database for the life of the process: one worker per
    database, and no restore while it runs. The kernel releases it when the process ends,
    also after a crash; it works across containers that share the data volume."""
    path = Path(db_path).parent / "worker.lock"
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o640)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise AlreadyRunning(f"another worker is using {db_path}") from None
        yield
    finally:
        os.close(fd)


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="python -m tlsight.worker")
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("run", help="run the worker (default)")
    commands.add_parser("backup", help="copy the database to <data>/backups/ (kept)")
    restore = commands.add_parser("restore", help="replace the database with a backup file")
    restore.add_argument("file", help="backup file, e.g. /data/backups/app-...-manual.db")
    password = commands.add_parser(
        "set-smtp-password", help="store the SMTP password (asked without echo, or from stdin)"
    )
    password.add_argument("--remove", action="store_true", help="delete the stored password")
    return parser.parse_args(argv)


def _backup_command(config: WorkerConfig, command: str, file: str | None) -> int:
    """`backup` and `restore`: print to stdout only (one writing process per log file)."""
    try:
        if command == "backup":
            path = backup(config.db_path, "manual")
            print(f"backup written: {path}")
            return 0
        with worker_lock(config.db_path):
            safety = restore(config.db_path, file or "")
        print(f"restored {file}; the previous database was saved to {safety}")
        return 0
    except AlreadyRunning:
        print(
            "ERROR the worker is running: docker compose stop worker web, then retry",
            file=sys.stderr,
        )
        return 1
    except (MigrationError, OSError, sqlite3.Error) as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 1


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    env = dict(os.environ)  # Settings page values are applied on top of it
    try:
        config: WorkerConfig = load_worker_config(env)
    except ConfigError as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 2
    if args.command == "set-smtp-password":
        return secret.command(config.smtp.password_file, remove=args.remove)
    if args.command in ("backup", "restore"):
        return _backup_command(config, args.command, getattr(args, "file", None))
    # The lock comes before the log files: a second worker must not write to worker.log
    # (one writing process per file, architecture, "Logging"), so it reports to stderr only.
    try:
        with worker_lock(config.db_path):
            return _start(config, env)
    except AlreadyRunning as exc:
        print(f"ERROR event=worker_already_running {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(
            f"ERROR event=lock_failed db={config.db_path} error={exc.strerror!r}", file=sys.stderr
        )
        return 1


def _start(config: WorkerConfig, env: Mapping[str, str]) -> int:
    try:
        setup_logging(config.log, "worker.log")
    except LogSetupError as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 1

    build = build_info()
    log_startup(log, "worker", build)
    return _run(config, env, build)


def _apply_settings(
    env_config: WorkerConfig, env: Mapping[str, str]
) -> tuple[WorkerConfig, dict[str, str]]:
    """Settings page values on top of the environment. If they no longer fit the
    environment (e.g. it changed), the environment alone applies and the page says why."""
    with connect_rw(env_config.db_path) as conn:
        overrides = settings.load(conn)
    config, error = env_config, None
    if overrides:
        try:
            config = settings.build(env, overrides)
        except ConfigError as exc:
            error = settings.error_text(exc)
            log.error("event=settings_invalid using=env reason=%r", error)
            overrides = {}
    for key in overrides:
        log.info("event=setting_from_ui key=%s value=%r", key, overrides[key])
    description = settings.describe(env, env_config, config, overrides, error)
    with connect_rw(config.db_path) as conn:
        store.record_settings(conn, settings.to_json(description), config.email_alerts)
    return config, overrides


def _run(env_config: WorkerConfig, env: Mapping[str, str], build: BuildInfo) -> int:
    try:
        version = migrate(env_config.db_path)
    except MigrationError as exc:
        log.error("event=migration_refused %s", exc)
        return 1
    with connect_rw(env_config.db_path) as conn:
        store.record_start(conn, to_iso(utc_now()), build.version, build.commit)
    config, _ = _apply_settings(env_config, env)
    # Lines before this one use LOG_LEVEL from the environment.
    set_log_level(config.log.level, log, "settings")
    for warning in config.startup_warnings():
        log.warning("event=config_warning %s", warning)
    log.info("event=email_alerts state=%s", config.email_alerts_state())
    if config.email_alerts_state() == "off reason=SMTP_password_not_set":
        # Why, without the password: missing, empty or not readable by UID 10001
        problem = mailer.password_problem(config.smtp)
        log.warning("event=smtp_password_unusable error=%r", problem)
    log.info("event=worker_ready schema_version=%s", version)

    stop = threading.Event()

    def request_stop(signum: int, _frame: object) -> None:
        log.info("event=stop_requested signal=%s", signal.Signals(signum).name)
        stop.set()

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)

    worker = Worker(config, env=env, env_config=env_config)
    try:
        processor = RequestProcessor(worker, stop=stop)
    except OSError as exc:
        log.error("event=ipc_unavailable dir=%s error=%r", config.ipc_dir, exc.strerror)
        return 1
    Loop(worker, stop=stop, process_requests=processor.process).run()
    log.info("event=stop component=worker")
    return 0
