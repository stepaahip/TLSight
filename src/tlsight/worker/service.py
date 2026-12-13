"""Worker operations: check an endpoint, run a cycle, deliver alerts.

A check, its alert state and any new alert are written in one transaction; emails are sent
after the commit and recorded in `alerts_sent` (architecture §9). A failed send stays pending
and is retried (end of every cycle and every 5 minutes) for ALERT_RETRY_WINDOW after the alert
was queued, then marked failed with an ERROR (roadmap D49); a sent alert is never sent again.
"""

from __future__ import annotations

import logging
import threading
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import timedelta

from tlsight.common.clock import from_iso, to_iso, utc_now
from tlsight.common.config import SmtpConfig, WorkerConfig
from tlsight.common.db import connect_rw
from tlsight.worker import mailer, store
from tlsight.worker.alerts import EmailContext, Observation, evaluate, render_email
from tlsight.worker.checker import CheckResult, Timeouts, run_check
from tlsight.worker.targets import TargetPolicy

log = logging.getLogger("tlsight.worker")

ALERT_RETRY_WINDOW = timedelta(hours=24)  # D49

# (host, port, connect_ip, policy, timeouts, *, cadata) -> result; cadata: custom CA (D47).
type Checker = Callable[..., CheckResult]
type Sender = Callable[[SmtpConfig, str, str], None]


@dataclass
class Worker:
    config: WorkerConfig
    check: Checker = run_check
    send: Sender = mailer.send
    # The process environment the configuration was loaded from; Settings page values are
    # applied on top of it (roadmap D52). env_config: the configuration without them.
    env: Mapping[str, str] = field(default_factory=dict)
    env_config: WorkerConfig | None = None
    policy: TargetPolicy = field(init=False)
    timeouts: Timeouts = field(init=False)
    # Checks asked for from the main page (D53), run one per loop tick in the background.
    # In memory only: a restart drops the queue (the next cycle checks everything anyway).
    check_queue: deque[int] = field(init=False, default_factory=deque)

    def __post_init__(self) -> None:
        if self.env_config is None:
            self.env_config = self.config
        self.reconfigure(self.config)

    def reconfigure(self, config: WorkerConfig) -> None:
        """Use a new effective configuration (Settings page); takes effect at once."""
        self.config = config
        self.policy = TargetPolicy.from_config(config)
        self.timeouts = Timeouts(config.connect_timeout_seconds, config.handshake_timeout_seconds)

    # -- checks ---------------------------------------------------------------------------

    def check_endpoint(
        self, endpoint: store.Endpoint, trigger: str, *, only_enabled: bool = False
    ) -> int | None:
        """Check one endpoint and store the result. Returns the check id, or None when the
        endpoint was deleted meanwhile (or disabled, with `only_enabled`)."""
        if only_enabled:
            # Re-read: the endpoint may have been disabled or deleted by a request handled
            # earlier in this cycle; skip it before connecting.
            with connect_rw(self.config.db_path) as conn:
                fresh = store.get_endpoint(conn, endpoint.id)
            if fresh is None or not fresh.enabled:
                reason = "deleted" if fresh is None else "disabled"
                log.info("event=check_skipped endpoint_id=%s reason=%s", endpoint.id, reason)
                return None
        with connect_rw(self.config.db_path) as conn:
            cadata = store.endpoint_ca_der(conn, endpoint.id)
        result = self.check(
            endpoint.host,
            endpoint.port,
            endpoint.connect_ip,
            self.policy,
            self.timeouts,
            cadata=cadata,
        )
        now = utc_now()
        checked_at = to_iso(now)
        alert_kind = None
        with connect_rw(self.config.db_path) as conn:
            current = store.get_endpoint(conn, endpoint.id)
            if current is None:
                log.info("event=check_skipped endpoint_id=%s reason=deleted", endpoint.id)
                return None
            if only_enabled and not current.enabled:
                log.info("event=check_skipped endpoint_id=%s reason=disabled", endpoint.id)
                return None
            check_id = store.insert_check(conn, endpoint.id, checked_at, trigger, result)
            if current.enabled:  # disabled endpoints send no alerts (D38)
                previous = store.load_alert_state(conn, endpoint.id)
                observation = Observation(
                    ok=result.ok,
                    not_after_utc=result.leaf.not_after_utc if result.leaf else None,
                    fingerprint_sha256=result.leaf.fingerprint_sha256 if result.leaf else None,
                    error=result.error,
                )
                state, event = evaluate(
                    previous,
                    observation,
                    now=now,
                    thresholds_days=self.config.alert_thresholds_days,
                    error_after_failures=self.config.alert_error_after_failures,
                )
                store.save_alert_state(conn, endpoint.id, state, checked_at)
                if event is not None:
                    leaf = result.leaf
                    subject, body = render_email(
                        event,
                        EmailContext(
                            endpoint_id=endpoint.id,
                            host=endpoint.host,
                            port=endpoint.port,
                            connect_ip=endpoint.connect_ip,
                            checked_at=checked_at,
                            not_after_utc=to_iso(leaf.not_after_utc) if leaf else None,
                            subject=leaf.subject if leaf else None,
                            issuer=leaf.issuer if leaf else None,
                            serial_hex=leaf.serial_hex if leaf else None,
                            fingerprint_sha256=leaf.fingerprint_sha256 if leaf else None,
                            connected_ip=result.connected_ip,
                            error=result.error,
                            consecutive_failures=state.consecutive_failures or None,
                        ),
                    )
                    if self.config.email_alerts:
                        store.queue_alert(conn, endpoint.id, event, subject, body, checked_at)
                        alert_kind = event.kind
                    else:
                        # The state above still advances: switching emails on later does not
                        # send what happened while they were off.
                        log.info(
                            "event=alert_skipped endpoint_id=%s kind=%s reason=email_alerts_off",
                            endpoint.id,
                            event.kind,
                        )

        days_left = result.leaf.days_left(now) if result.leaf else None
        log.info(
            "event=check_result endpoint_id=%s host=%s port=%s trigger=%s ok=%s days_left=%s"
            " connected_ip=%s duration_ms=%s error=%r",
            endpoint.id,
            endpoint.host,
            endpoint.port,
            trigger,
            result.ok,
            days_left,
            result.connected_ip,
            result.duration_ms,
            result.error,
        )
        if alert_kind:
            log.info("event=alert_queued endpoint_id=%s kind=%s", endpoint.id, alert_kind)
        return check_id

    def delete_old_checks(self) -> int:
        """Retention (D46): checks older than CHECK_RETENTION_DAYS, except each endpoint's
        latest; unused certificates and chains go with them."""
        cutoff = to_iso(utc_now() - timedelta(days=self.config.check_retention_days))
        with connect_rw(self.config.db_path) as conn:
            deleted = store.delete_checks_before(conn, cutoff)
        log.info("event=retention checks_deleted=%s cutoff=%s", deleted, cutoff)
        return deleted

    def queue_checks(self, endpoint_ids: list[int]) -> int:
        """Queue manual checks of enabled endpoints; returns how many were newly queued
        (an endpoint already waiting is not queued twice)."""
        waiting = set(self.check_queue)
        queued = 0
        for endpoint_id in endpoint_ids:
            if endpoint_id not in waiting:
                self.check_queue.append(endpoint_id)
                waiting.add(endpoint_id)
                queued += 1
        return queued

    def check_queued(self) -> bool:
        """Run the oldest queued check. Returns True when the queue had an entry. An endpoint
        deleted or disabled meanwhile is skipped."""
        if not self.check_queue:
            return False
        endpoint_id = self.check_queue.popleft()
        with connect_rw(self.config.db_path) as conn:
            endpoint = store.get_endpoint(conn, endpoint_id)
        if endpoint is None:
            log.info("event=check_skipped endpoint_id=%s reason=deleted", endpoint_id)
            return True
        self.check_endpoint(endpoint, "manual", only_enabled=True)
        return True

    def check_unchecked(self) -> bool:
        """Check the oldest enabled endpoint that has no check yet (CSV import adds rows
        without checking them, roadmap D43). Returns True when one was checked."""
        with connect_rw(self.config.db_path) as conn:
            endpoint = store.next_unchecked_endpoint(conn)
        if endpoint is None:
            return False
        self.check_endpoint(endpoint, "scheduled", only_enabled=True)
        return True

    def run_cycle(
        self,
        stop: threading.Event | None = None,
        between: Callable[[], object] | None = None,
    ) -> int:
        """Check every enabled endpoint once; stop between endpoints when asked.

        `between` runs after each endpoint: the loop passes request processing, so UI requests
        are answered during a long cycle (step 2e). A disabled or deleted endpoint is skipped.
        """
        started = to_iso(utc_now())
        with connect_rw(self.config.db_path) as conn:
            endpoints = store.enabled_endpoints(conn)
            store.record_cycle(conn, started, None, None)
        log.info("event=cycle_start endpoints=%s", len(endpoints))
        checked = 0
        for endpoint in endpoints:
            if stop is not None and stop.is_set():
                log.info("event=cycle_interrupted checked=%s", checked)
                break
            if self.check_endpoint(endpoint, "scheduled", only_enabled=True) is not None:
                checked += 1
            if between is not None:
                between()
        with connect_rw(self.config.db_path) as conn:
            store.record_cycle(conn, started, to_iso(utc_now()), checked)
        log.info("event=cycle_finish checked=%s", checked)
        self.deliver_alerts()
        return checked

    # -- alerts ---------------------------------------------------------------------------

    def deliver_alerts(self) -> int:
        """Send pending alerts. Returns the number sent. Nothing is sent while alert emails are
        off; alerts queued before stay pending until they are switched on again."""
        if not self.config.email_alerts:
            return 0
        with connect_rw(self.config.db_path) as conn:
            pending = store.pending_alerts(conn)
        sent = 0
        for alert in pending:
            attempts = alert.attempts + 1
            try:
                self.send(self.config.smtp, alert.subject, alert.body)
            except mailer.MailError as exc:
                expired = utc_now() - from_iso(alert.created_at) >= ALERT_RETRY_WINDOW
                final = expired
                with connect_rw(self.config.db_path) as conn:
                    store.mark_alert(
                        conn,
                        alert.id,
                        status="failed" if final else "pending",
                        attempts=attempts,
                        last_error=str(exc),
                        sent_at=None,
                    )
                # The last failure is an ERROR: this alert is given up and will not be sent.
                log.log(
                    logging.ERROR if final else logging.WARNING,
                    "event=alert_send_failed alert_id=%s endpoint_id=%s kind=%s attempt=%s"
                    " final=%s error=%r",
                    alert.id,
                    alert.endpoint_id,
                    alert.kind,
                    attempts,
                    final,
                    str(exc),
                )
                continue
            with connect_rw(self.config.db_path) as conn:
                store.mark_alert(
                    conn,
                    alert.id,
                    status="sent",
                    attempts=attempts,
                    last_error=None,
                    sent_at=to_iso(utc_now()),
                )
            sent += 1
            log.info(
                "event=alert_sent alert_id=%s endpoint_id=%s kind=%s",
                alert.id,
                alert.endpoint_id,
                alert.kind,
            )
        return sent
