"""Worker process: `python -m ssl_monitor.worker`.

Startup: config → logging → first log line and warnings → migrations → worker_status.
Loop (no APScheduler, architecture §3): every second touch the heartbeat file and process
request files (also between endpoints of a cycle); every CHECK_INTERVAL_SECONDS run a check
cycle; retry pending alerts.
SIGTERM/SIGINT: the current check finishes, then the process exits.
"""

from __future__ import annotations

import logging
import signal
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path

from ssl_monitor.common.clock import to_iso, utc_now
from ssl_monitor.common.config import ConfigError, WorkerConfig, load_worker_config
from ssl_monitor.common.db import connect_rw
from ssl_monitor.common.logs import LogSetupError, log_startup, setup_logging
from ssl_monitor.common.version import build_info
from ssl_monitor.worker import store
from ssl_monitor.worker.migrate import MigrationError, migrate
from ssl_monitor.worker.requests import RequestProcessor
from ssl_monitor.worker.service import Worker

log = logging.getLogger("ssl_monitor.worker")

HEARTBEAT_FILE = Path("/tmp/worker-heartbeat")  # noqa: S108 - tmpfs in the container; health check reads its age
TICK_SECONDS = 1.0
DB_HEARTBEAT_SECONDS = 30.0
ALERT_RETRY_SECONDS = 300.0
RETENTION_SECONDS = 86400.0  # old checks are deleted once a day (D46), first right after start


class Loop:
    def __init__(
        self,
        worker: Worker,
        *,
        stop: threading.Event | None = None,
        clock: Callable[[], float] = time.monotonic,
        heartbeat_file: Path = HEARTBEAT_FILE,
        process_requests: Callable[[], object] | None = None,
    ) -> None:
        self.worker = worker
        self.stop = stop or threading.Event()
        self.clock = clock
        self.heartbeat_file = heartbeat_file
        self.process_requests = process_requests or (lambda: None)
        interval = worker.config.check_interval_seconds
        now = clock()
        self.next_cycle = now if worker.config.run_on_startup else now + interval
        self.next_db_heartbeat = now
        self.next_alert_retry = now + ALERT_RETRY_SECONDS
        self.next_retention = now
        self.backlog = False  # an unchecked endpoint was just checked: do not sleep

    def _housekeeping(self) -> None:
        """Heartbeat file, DB heartbeat (throttled), request files and one new endpoint.

        Runs every tick and between endpoints of a cycle, so a long cycle stays healthy and
        UI requests are answered during it. Imported endpoints are checked one per call, so
        requests are never blocked behind a whole import (roadmap D43).
        """
        now = self.clock()
        self.heartbeat_file.touch()
        if now >= self.next_db_heartbeat:
            with connect_rw(self.worker.config.db_path) as conn:
                store.record_heartbeat(conn, to_iso(utc_now()))
            self.next_db_heartbeat = now + DB_HEARTBEAT_SECONDS
        self.process_requests()
        self.backlog = self.worker.check_unchecked()

    def tick(self) -> None:
        now = self.clock()
        self._housekeeping()
        if now >= self.next_cycle:
            self.worker.run_cycle(self.stop, between=self._housekeeping)
            self.next_cycle = self.clock() + self.worker.config.check_interval_seconds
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


def main(argv: list[str] | None = None) -> int:
    try:
        config: WorkerConfig = load_worker_config()
    except ConfigError as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 2
    try:
        setup_logging(config.log, "worker.log")
    except LogSetupError as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 1

    build = build_info()
    log_startup(log, "worker", build)
    for warning in config.startup_warnings():
        log.warning("event=config_warning %s", warning)

    try:
        version = migrate(config.db_path)
    except MigrationError as exc:
        log.error("event=migration_refused %s", exc)
        return 1
    with connect_rw(config.db_path) as conn:
        store.record_start(conn, to_iso(utc_now()), build.version, build.commit)
    log.info("event=worker_ready schema_version=%s", version)

    stop = threading.Event()

    def request_stop(signum: int, _frame: object) -> None:
        log.info("event=stop_requested signal=%s", signal.Signals(signum).name)
        stop.set()

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)

    worker = Worker(config)
    try:
        processor = RequestProcessor(worker, stop=stop)
    except OSError as exc:
        log.error("event=ipc_unavailable dir=%s error=%r", config.ipc_dir, exc.strerror)
        return 1
    Loop(worker, stop=stop, process_requests=processor.process).run()
    log.info("event=stop component=worker")
    return 0
