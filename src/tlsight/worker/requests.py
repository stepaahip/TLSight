"""Worker side of the request-file protocol (architecture §5).

Each pass: delete expired results and stale `.tmp` files, take the oldest request files (at
most MAX_PENDING_REQUESTS, extra files are dropped), and for each one: open without following
links, size ≤ 4 KiB, delete it, validate strictly (`common.ipc`), apply the target policy,
run the action, write the result. Everything rejected is logged with a safe reason; when the
file name is a valid id, a `rejected` result is written so the UI does not wait for a timeout.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import logging
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from tlsight.common import ipc
from tlsight.common.clock import to_iso, utc_now
from tlsight.common.config import ConfigError, WorkerConfig
from tlsight.common.db import connect_rw
from tlsight.common.logs import set_log_level
from tlsight.common.masking import mask_secrets
from tlsight.worker import mailer, settings, store
from tlsight.worker.checker import CheckResult
from tlsight.worker.service import Worker
from tlsight.worker.targets import TargetDenied, validate_static
from tlsight.worker.x509 import CertificateParseError, ChainCert, parse_ca_upload

log = logging.getLogger("tlsight.worker.requests")

# Result files are capped at 4 KiB like requests: long certificate fields are shortened.
MAX_TEXT_CHARS = 256
MAX_SAN_ITEMS = 10
# Import results list only failed rows; reasons are shortened so 20 rows fit in 4 KiB.
MAX_IMPORT_ERROR_CHARS = 100

TEST_EMAIL_SUBJECT = "[TLSight] Test email"
TEST_EMAIL_BODY = (
    "This is a test email from TLSight.\n\n"
    "If you received it, SMTP settings work and alerts will be delivered to this address.\n"
)


class Outcome:
    """What an action returns: status for the result file, data, safe error text."""

    __slots__ = ("data", "error", "status")

    def __init__(
        self, status: str, data: dict[str, Any] | None = None, error: str | None = None
    ) -> None:
        self.status = status
        self.data = data or {}
        self.error = error


def _short(text: str | None) -> str | None:
    if text is None or len(text) <= MAX_TEXT_CHARS:
        return text
    return text[: MAX_TEXT_CHARS - 3] + "..."


def summarize(result: CheckResult) -> dict[str, Any]:
    """Ad hoc check summary for the UI (not stored)."""
    leaf = result.leaf
    now = utc_now()
    return {
        "ok": result.ok,
        "error": _short(result.error),
        "connected_ip": result.connected_ip,
        "duration_ms": result.duration_ms,
        "not_before_utc": to_iso(leaf.not_before_utc) if leaf else None,
        "not_after_utc": to_iso(leaf.not_after_utc) if leaf else None,
        "days_left": leaf.days_left(now) if leaf else None,
        "subject": _short(leaf.subject) if leaf else None,
        "issuer": _short(leaf.issuer) if leaf else None,
        "serial_hex": _short(leaf.serial_hex) if leaf else None,
        "fingerprint_sha256": leaf.fingerprint_sha256 if leaf else None,
        "san_dns": list(leaf.san_dns[:MAX_SAN_ITEMS]) if leaf else None,
        "san_dns_count": len(leaf.san_dns) if leaf else None,
        "trust_status": result.trust.status if result.trust else None,
        "trust_reason": _short(result.trust.reason) if result.trust else None,
    }


class RequestProcessor:
    def __init__(
        self,
        worker: Worker,
        *,
        stop: threading.Event | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.worker = worker
        self.stop = stop or threading.Event()
        self.clock = clock  # wall clock, compared with file mtimes
        ipc.ensure_dirs(self.config.ipc_dir)

    @property
    def config(self) -> WorkerConfig:
        """The worker's current configuration: the Settings page may change it (D52)."""
        return self.worker.config

    @config.setter
    def config(self, value: WorkerConfig) -> None:
        self.worker.config = value

    # -- pass ----------------------------------------------------------------------------

    def process(self) -> int:
        """One pass over the request directory. Returns the number of requests handled."""
        self._cleanup()
        files = self._request_files()
        limit = self.config.max_pending_requests
        for extra in files[limit:]:
            self._drop(extra, "queue full")
        handled = 0
        for path in files[:limit]:
            if self.stop.is_set():
                break
            self._handle(path)
            handled += 1
        return handled

    def _request_files(self) -> list[Path]:
        entries = []
        for path in ipc.requests_dir(self.config.ipc_dir).glob("*.json"):
            with contextlib.suppress(FileNotFoundError):
                entries.append((path.lstat().st_mtime, path.name, path))
        return [path for _, _, path in sorted(entries)]

    def _cleanup(self) -> None:
        now = self.clock()
        stale = [
            (ipc.results_dir(self.config.ipc_dir), "*", self.config.result_ttl_seconds),
            (ipc.requests_dir(self.config.ipc_dir), "*.tmp", self.config.request_ttl_seconds),
        ]
        for directory, pattern, ttl in stale:
            for path in directory.glob(pattern):
                with contextlib.suppress(FileNotFoundError):
                    if now - path.lstat().st_mtime > ttl:
                        path.unlink()
                        log.info("event=ipc_file_expired file=%s/%s", directory.name, path.name)
        # Anything else in requests/ (not *.json, not *.tmp) is not ours: drop it.
        for path in ipc.requests_dir(self.config.ipc_dir).iterdir():
            if not (path.name.endswith(".json") or path.name.endswith(".tmp")):
                self._drop(path, "unexpected file name")

    def _drop(self, path: Path, reason: str) -> None:
        file_id = path.name.removesuffix(".json")
        _remove(path)
        log.warning("event=request_rejected file=%r reason=%r", path.name[:80], reason)
        if ipc.is_request_id(file_id) and path.name.endswith(".json"):
            self._write(file_id, None, Outcome("rejected", error=reason))

    # -- one request ---------------------------------------------------------------------

    def _handle(self, path: Path) -> None:
        file_id = path.name.removesuffix(".json")
        if not ipc.is_request_id(file_id):
            self._drop(path, "file name is not a UUID4")
            return
        try:
            # Up to 32 KiB here; validate_request then applies 4 KiB to every action but
            # set_endpoint_ca (D47).
            data = ipc.read_limited(path, ipc.MAX_LARGE_FILE_BYTES)
        except ipc.RequestRejected as exc:
            self._drop(path, str(exc))
            return
        finally:
            # Delete before running: a request that crashes the worker is not retried forever.
            _remove(path)
        try:
            request = ipc.validate_request(
                data, file_id, now=utc_now(), ttl_seconds=self.config.request_ttl_seconds
            )
        except ipc.RequestRejected as exc:
            log.warning("event=request_rejected id=%s reason=%r", file_id, str(exc))
            self._write(file_id, None, Outcome("rejected", error=str(exc)))
            return

        started = time.monotonic()
        try:
            outcome = self._run(request)
        except Exception:
            log.exception("event=request_failed id=%s action=%s", request.id, request.action)
            outcome = Outcome("error", error="internal error, see the worker log")
        log.info(
            "event=request_done id=%s action=%s status=%s duration_ms=%s error=%r",
            request.id,
            request.action,
            outcome.status,
            int((time.monotonic() - started) * 1000),
            outcome.error,
        )
        self._write(request.id, request.action, outcome)

    def _write(self, request_id: str, action: str | None, outcome: Outcome) -> None:
        try:
            ipc.write_result(
                self.config.ipc_dir,
                request_id,
                action,
                outcome.status,
                now=utc_now(),
                data=outcome.data,
                error=_short(mask_secrets(outcome.error) if outcome.error else None),
            )
        except (OSError, ValueError) as exc:
            log.error("event=result_write_failed id=%s error=%r", request_id, str(exc))

    # -- actions -------------------------------------------------------------------------

    def _run(self, request: ipc.Request) -> Outcome:
        p = request.params
        match request.action:
            case "add_endpoint":
                return self._add(p["host"], p["port"], p["connect_ip"], p["ca_b64"])
            case "update_endpoint":
                return self._update(p["endpoint_id"], p["enabled"])
            case "set_connect_ip":
                return self._set_connect_ip(p["endpoint_id"], p["connect_ip"])
            case "delete_endpoint":
                return self._delete(p["endpoint_id"])
            case "check_endpoint":
                return self._check(p["endpoint_id"])
            case "adhoc_check":
                return self._adhoc(p["host"], p["port"], p["connect_ip"])
            case "import_endpoints":
                return self._import(p["rows"])
            case "set_endpoint_ca":
                return self._set_ca(p["endpoint_id"], p["data_b64"])
            case "clear_endpoint_ca":
                return self._clear_ca(p["endpoint_id"])
            case "send_test_email":
                return self._test_email()
            case "set_settings":
                return self._set_settings(p["values"])
            case "check_endpoints":
                return self._check_many(p["endpoint_ids"])
            case "check_all":
                return self._check_many(None)
            case "update_endpoints":
                return self._update_many(p["endpoint_ids"], p["enabled"])
            case "delete_endpoints":
                return self._delete_many(p["endpoint_ids"])
        raise AssertionError(f"unhandled action {request.action}")  # validated before

    def _insert(
        self, host: str, port: int, connect_ip: str | None, cas: tuple[ChainCert, ...] = ()
    ) -> Outcome:
        """Policy, endpoint limit and insert (with its custom CA, if any, in the same
        transaction); shared by add and import. No check here."""
        try:
            target = validate_static(host, port, connect_ip, self.worker.policy)
        except TargetDenied as exc:
            return Outcome("denied", error=exc.reason)
        with connect_rw(self.config.db_path) as conn:
            existing = store.find_endpoint(conn, target.host, target.port, target.connect_ip)
            if existing is not None:
                return Outcome("exists", {"endpoint_id": existing})
            if store.count_endpoints(conn) >= self.config.max_endpoints:
                limit = self.config.max_endpoints
                return Outcome("denied", error=f"endpoint limit reached ({limit}, MAX_ENDPOINTS)")
            now = to_iso(utc_now())
            endpoint_id, created = store.insert_endpoint(
                conn, target.host, target.port, target.connect_ip, now
            )
            if created and cas:
                store.set_endpoint_cas(conn, endpoint_id, cas, now)
        if not created:
            return Outcome("exists", {"endpoint_id": endpoint_id})
        log.info(
            "event=endpoint_added endpoint_id=%s host=%s port=%s connect_ip=%s custom_ca=%s",
            endpoint_id,
            target.host,
            target.port,
            target.connect_ip,
            len(cas),
        )
        return Outcome("ok", {"endpoint_id": endpoint_id, "target": target})

    def _add(
        self, host: str, port: int, connect_ip: str | None, ca_b64: str | None = None
    ) -> Outcome:
        cas: tuple[ChainCert, ...] = ()
        if ca_b64 is not None:
            parsed = _parse_ca(ca_b64)
            if isinstance(parsed, Outcome):
                return parsed
            cas = parsed
        outcome = self._insert(host, port, connect_ip, cas)
        if outcome.status != "ok":
            # A duplicate keeps its own CA: the UI points to the endpoint page.
            return outcome
        endpoint_id, target = outcome.data["endpoint_id"], outcome.data["target"]
        # Checked right away so the table has data at once (owner decision, step 2e).
        endpoint = store.Endpoint(endpoint_id, target.host, target.port, target.connect_ip, True)
        check_id = self.worker.check_endpoint(endpoint, "manual")
        return Outcome("ok", {"endpoint_id": endpoint_id, "check_id": check_id})

    def _import(self, rows: list[dict[str, Any]]) -> Outcome:
        """Add rows without checking them; new endpoints are checked in the background
        (`Worker.check_unchecked`, roadmap D43). Lists failed rows by index."""
        added, exists, failed = [], 0, []
        for index, row in enumerate(rows):
            outcome = self._insert(row["host"], row["port"], row["connect_ip"])
            if outcome.status == "ok":
                added.append(outcome.data["endpoint_id"])
            elif outcome.status == "exists":
                exists += 1
            else:
                reason = mask_secrets(outcome.error or outcome.status)
                if len(reason) > MAX_IMPORT_ERROR_CHARS:
                    reason = reason[: MAX_IMPORT_ERROR_CHARS - 3] + "..."
                failed.append({"index": index, "error": reason})
        log.info(
            "event=endpoints_imported rows=%s added=%s exists=%s failed=%s",
            len(rows),
            len(added),
            exists,
            len(failed),
        )
        return Outcome("ok", {"added": added, "exists": exists, "failed": failed})

    def _update(self, endpoint_id: int, enabled: bool) -> Outcome:
        with connect_rw(self.config.db_path) as conn:
            found = store.set_endpoint_enabled(conn, endpoint_id, enabled, to_iso(utc_now()))
        if not found:
            return Outcome("not_found", error=f"endpoint {endpoint_id} not found")
        log.info("event=endpoint_updated endpoint_id=%s enabled=%s", endpoint_id, enabled)
        return Outcome("ok", {"endpoint_id": endpoint_id, "enabled": enabled})

    def _set_connect_ip(self, endpoint_id: int, connect_ip: str | None) -> Outcome:
        """Change or remove the connect IP; same id, history and alert state."""
        with connect_rw(self.config.db_path) as conn:
            endpoint = store.get_endpoint(conn, endpoint_id)
            if endpoint is None:
                return Outcome("not_found", error=f"endpoint {endpoint_id} not found")
            try:
                target = validate_static(
                    endpoint.host, endpoint.port, connect_ip, self.worker.policy
                )
            except TargetDenied as exc:
                return Outcome("denied", error=exc.reason)
            other = store.find_endpoint(conn, target.host, target.port, target.connect_ip)
            if other is not None and other != endpoint_id:
                return Outcome("exists", {"endpoint_id": other})
            store.set_endpoint_connect_ip(conn, endpoint_id, target.connect_ip, to_iso(utc_now()))
        log.info(
            "event=endpoint_connect_ip_set endpoint_id=%s old=%s new=%s",
            endpoint_id,
            endpoint.connect_ip,
            target.connect_ip,
        )
        updated = store.Endpoint(
            endpoint_id, target.host, target.port, target.connect_ip, endpoint.enabled
        )
        check_id = self.worker.check_endpoint(updated, "manual")
        return Outcome(
            "ok",
            {"endpoint_id": endpoint_id, "connect_ip": target.connect_ip, "check_id": check_id},
        )

    def _delete(self, endpoint_id: int) -> Outcome:
        with connect_rw(self.config.db_path) as conn:
            found = store.delete_endpoint(conn, endpoint_id)
        if not found:
            return Outcome("not_found", error=f"endpoint {endpoint_id} not found")
        log.info("event=endpoint_deleted endpoint_id=%s", endpoint_id)
        return Outcome("ok", {"endpoint_id": endpoint_id})

    def _check(self, endpoint_id: int) -> Outcome:
        with connect_rw(self.config.db_path) as conn:
            endpoint = store.get_endpoint(conn, endpoint_id)
        if endpoint is None:
            return Outcome("not_found", error=f"endpoint {endpoint_id} not found")
        check_id = self.worker.check_endpoint(endpoint, "manual")
        if check_id is None:  # deleted while the check ran
            return Outcome("not_found", error=f"endpoint {endpoint_id} not found")
        return Outcome("ok", {"endpoint_id": endpoint_id, "check_id": check_id})

    # -- bulk actions (D53) -----------------------------------------------------------------

    def _check_many(self, endpoint_ids: list[int] | None) -> Outcome:
        """Queue checks of the given endpoints (None: all enabled ones). Disabled and unknown
        ids are skipped and listed; the checks run in the background, one per loop tick."""
        with connect_rw(self.config.db_path) as conn:
            enabled = [e.id for e in store.enabled_endpoints(conn)]
        if endpoint_ids is None:
            wanted, skipped = enabled, []
        else:
            known = set(enabled)
            wanted = [i for i in endpoint_ids if i in known]
            skipped = [i for i in endpoint_ids if i not in known]
        queued = self.worker.queue_checks(wanted)
        log.info(
            "event=checks_queued requested=%s queued=%s skipped=%s all=%s",
            len(wanted) + len(skipped),
            queued,
            len(skipped),
            endpoint_ids is None,
        )
        return Outcome("ok", {"endpoint_ids": wanted, "queued": queued, "skipped": skipped})

    def _update_many(self, endpoint_ids: list[int], enabled: bool) -> Outcome:
        now = to_iso(utc_now())
        updated, not_found = [], []
        with connect_rw(self.config.db_path) as conn:
            for endpoint_id in endpoint_ids:
                if store.set_endpoint_enabled(conn, endpoint_id, enabled, now):
                    updated.append(endpoint_id)
                else:
                    not_found.append(endpoint_id)
        for endpoint_id in updated:
            log.info("event=endpoint_updated endpoint_id=%s enabled=%s", endpoint_id, enabled)
        return Outcome("ok", {"updated": updated, "not_found": not_found, "enabled": enabled})

    def _delete_many(self, endpoint_ids: list[int]) -> Outcome:
        deleted, not_found = [], []
        with connect_rw(self.config.db_path) as conn:
            for endpoint_id in endpoint_ids:
                (deleted if store.delete_endpoint(conn, endpoint_id) else not_found).append(
                    endpoint_id
                )
        for endpoint_id in deleted:
            log.info("event=endpoint_deleted endpoint_id=%s", endpoint_id)
        return Outcome("ok", {"deleted": deleted, "not_found": not_found})

    def _adhoc(self, host: str, port: int, connect_ip: str | None) -> Outcome:
        try:
            target = validate_static(host, port, connect_ip, self.worker.policy)
        except TargetDenied as exc:
            return Outcome("denied", error=exc.reason)
        result = self.worker.check(
            target.host, target.port, target.connect_ip, self.worker.policy, self.worker.timeouts
        )
        summary = summarize(result)
        summary.update(host=target.host, port=target.port, connect_ip=target.connect_ip)
        return Outcome("ok", summary)

    def _set_ca(self, endpoint_id: int, data_b64: str) -> Outcome:
        """Custom CA for one endpoint (D47): parsed and checked here, then a check runs."""
        certs = _parse_ca(data_b64)
        if isinstance(certs, Outcome):
            return certs
        with connect_rw(self.config.db_path) as conn:
            endpoint = store.get_endpoint(conn, endpoint_id)
            if endpoint is None:
                return Outcome("not_found", error=f"endpoint {endpoint_id} not found")
            store.set_endpoint_cas(conn, endpoint_id, certs, to_iso(utc_now()))
        log.info(
            "event=endpoint_ca_set endpoint_id=%s certificates=%s fingerprints=%s",
            endpoint_id,
            len(certs),
            ",".join(c.fingerprint_sha256[:16] for c in certs),
        )
        check_id = self.worker.check_endpoint(endpoint, "manual")
        return Outcome(
            "ok", {"endpoint_id": endpoint_id, "certificates": len(certs), "check_id": check_id}
        )

    def _clear_ca(self, endpoint_id: int) -> Outcome:
        with connect_rw(self.config.db_path) as conn:
            endpoint = store.get_endpoint(conn, endpoint_id)
            if endpoint is None:
                return Outcome("not_found", error=f"endpoint {endpoint_id} not found")
            removed = store.clear_endpoint_cas(conn, endpoint_id)
        log.info("event=endpoint_ca_cleared endpoint_id=%s certificates=%s", endpoint_id, removed)
        check_id = self.worker.check_endpoint(endpoint, "manual")
        return Outcome("ok", {"endpoint_id": endpoint_id, "check_id": check_id})

    def _test_email(self) -> Outcome:
        # Only while email alerts are on (owner decision 2026-12-13): the test checks the setup
        # that alerts use, and "off" means no email at all.
        if not self.config.email_alerts:
            state = self.config.email_alerts_state().removeprefix("off reason=")
            log.info("event=test_email_refused reason=%s", state)
            return Outcome("denied", error=f"email alerts are off ({state}); switch them on first")
        smtp = self.config.smtp
        try:
            self.worker.send(smtp, TEST_EMAIL_SUBJECT, TEST_EMAIL_BODY)
        except mailer.MailError as exc:
            log.warning("event=test_email_failed error=%r", str(exc))
            return Outcome("error", error=str(exc))
        log.info("event=test_email_sent recipients=%s", len(smtp.alert_to))
        return Outcome("ok", {"recipients": list(smtp.alert_to)})

    def _set_settings(self, changes: dict[str, str | None]) -> Outcome:
        """Settings page (D52): validate the new values together with the environment, store
        them, use them at once and publish them for web."""
        changes = {k: (v.strip() if v is not None else None) for k, v in changes.items()}
        with connect_rw(self.config.db_path) as conn:
            overrides = settings.load(conn)
        wanted = {k: v for k, v in overrides.items() if k not in changes}
        wanted |= {k: v for k, v in changes.items() if v is not None}
        try:
            config = settings.build(self.worker.env, wanted)
        except ConfigError as exc:
            reason = settings.error_text(exc)
            log.warning("event=settings_rejected reason=%r", reason)
            return Outcome("rejected", error=reason)
        changed = settings.changes(self.config, config)
        env_config = self.worker.env_config or self.config
        description = settings.describe(self.worker.env, env_config, config, wanted)
        with connect_rw(self.config.db_path) as conn:
            settings.save(conn, changes, to_iso(utc_now()))
            store.record_settings(conn, settings.to_json(description), config.email_alerts)
        old_retention = self.config.check_retention_days
        self.worker.reconfigure(config)
        for key, (old, new) in changed.items():
            source = description["values"][key]["source"]
            log.info("event=settings_changed key=%s old=%r new=%r source=%s", key, old, new, source)
        if "EMAIL_ALERTS" in changed or "SMTP_FROM" in changed or "ALERT_TO" in changed:
            log.info("event=email_alerts state=%s", config.email_alerts_state())
            if config.email_alerts_state() == "off reason=SMTP_password_not_set":
                problem = mailer.password_problem(config.smtp)
                log.warning("event=smtp_password_unusable error=%r", problem)
        if "LOG_LEVEL" in changed:
            set_log_level(config.log.level, log, "settings")
        if config.check_retention_days < old_retention:
            self.worker.delete_old_checks()
        return Outcome("ok", {"changed": list(changed)})


def _parse_ca(data_b64: str) -> tuple[ChainCert, ...] | Outcome:
    """Decode and parse an uploaded custom CA file (D47); an Outcome when it is unusable."""
    try:
        data = base64.b64decode(data_b64, validate=True)
    except binascii.Error:
        return Outcome("rejected", error="the file is not valid base64")
    try:
        return parse_ca_upload(data)
    except CertificateParseError as exc:
        return Outcome("rejected", error=f"not a usable CA certificate: {exc}")


def _remove(path: Path) -> None:
    """Delete a file, or an empty directory someone put in the queue; never raises."""
    try:
        if path.is_dir() and not path.is_symlink():
            path.rmdir()
        else:
            path.unlink()
    except OSError as exc:
        if not isinstance(exc, FileNotFoundError):
            log.error("event=ipc_remove_failed file=%r error=%r", path.name[:80], exc.strerror)
