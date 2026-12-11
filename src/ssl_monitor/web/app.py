"""Flask app factory. Gunicorn entry point: `ssl_monitor.web.wsgi:app`.

Reads the database with `mode=ro` only; every action becomes a request file for the worker
(`202 {"request_id"}`), the UI polls `GET /api/requests/<id>` (architecture §5).
Security (CLAUDE.md): TRUSTED_HOSTS, `X-Requested-By` on state-changing requests, JSON bodies
≤ 4 KiB, CSP without inline scripts or styles, Jinja2 auto-escaping.
"""

from __future__ import annotations

import logging
import sqlite3
import time
from typing import Any

from flask import Flask, Response, g, jsonify, render_template, request
from werkzeug.exceptions import HTTPException

from ssl_monitor.common import ipc
from ssl_monitor.common.clock import utc_now
from ssl_monitor.common.config import WebConfig, load_web_config
from ssl_monitor.common.db import connect_ro
from ssl_monitor.common.logs import ACCESS_LOGGER, log_startup, setup_access_log, setup_logging
from ssl_monitor.common.version import build_info
from ssl_monitor.web import csvfile, metrics, queries

log = logging.getLogger("ssl_monitor.web")
access_log = logging.getLogger(ACCESS_LOGGER)

REQUESTED_BY_HEADER = "X-Requested-By"
REQUESTED_BY_VALUE = "ssl-monitor"
STATE_CHANGING = frozenset({"POST", "PUT", "PATCH", "DELETE"})
DEFAULT_PORT = 443

CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)
SECURITY_HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


def _error(message: str, status: int, **extra: Any) -> tuple[Response, int]:
    return jsonify({"error": message, **extra}), status


def _target_params(body: dict[str, Any]) -> dict[str, Any]:
    """Host/port/connect_ip from a JSON body: trimmed strings, empty connect_ip → None.

    Types are checked by `ipc.validate_params`; the target policy is the worker's job.
    """
    host = body.get("host")
    connect_ip = body.get("connect_ip")
    if isinstance(host, str):
        host = host.strip()
    if isinstance(connect_ip, str):
        connect_ip = connect_ip.strip() or None
    params = {"host": host, "port": body.get("port", DEFAULT_PORT), "connect_ip": connect_ip}
    unknown = sorted(set(body) - set(params))
    if unknown:
        raise ipc.RequestRejected(f"unknown fields: {', '.join(unknown)}")
    return params


def create_app(config: WebConfig | None = None, *, configure_logging: bool = True) -> Flask:
    config = config or load_web_config()
    build = build_info()
    if configure_logging:
        # Opened here, in the Gunicorn worker process (one writer per file, architecture §11).
        setup_logging(config.log, "app.log")
        setup_access_log(config.log, "access.log")
        log_startup(log, "web", build)

    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config.update(
        TRUSTED_HOSTS=list(config.trusted_hosts),
        MAX_CONTENT_LENGTH=ipc.MAX_FILE_BYTES,
        JSON_SORT_KEYS=False,
        SEND_FILE_MAX_AGE_DEFAULT=0,
    )

    def body() -> dict[str, Any]:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            raise ipc.RequestRejected("body must be a JSON object")
        return data

    def submit(action: str, params: dict[str, Any]) -> tuple[Response, int]:
        try:
            request_id = ipc.submit(
                config.ipc_dir,
                action,
                params,
                now=utc_now(),
                max_pending=config.max_pending_requests,
            )
        except ipc.QueueFull:
            log.warning("event=request_queue_full action=%s", action)
            return _error("too many pending requests, try again shortly", 429)
        except FileNotFoundError:
            return _error("worker is not ready (request directory missing)", 503)
        log.info("event=request_submitted id=%s action=%s", request_id, action)
        return jsonify({"request_id": request_id}), 202

    # -- request guards and headers -----------------------------------------------------

    @app.before_request
    def start_timer() -> None:
        g.started = time.monotonic()

    @app.before_request
    def require_header() -> tuple[Response, int] | None:
        if request.method in STATE_CHANGING:
            if request.headers.get(REQUESTED_BY_HEADER) != REQUESTED_BY_VALUE:
                log.warning(
                    "event=request_refused reason=missing_header method=%s path=%s",
                    request.method,
                    request.path,
                )
                return _error(f"{REQUESTED_BY_HEADER} header required", 403)
            if request.content_length and not request.is_json:
                return _error("Content-Type must be application/json", 415)
        return None

    @app.after_request
    def security_headers(response: Response) -> Response:
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        if request.path.startswith("/api/") or request.path in ("/metrics", "/health"):
            response.headers["Cache-Control"] = "no-store"
        # Path only (no query string); the client is edge, X-Forwarded-For has the browser.
        access_log.info(
            'client=%s method=%s path="%s" status=%s bytes=%s duration_ms=%s',
            request.headers.get("X-Forwarded-For", request.remote_addr),
            request.method,
            request.path[:200],
            response.status_code,
            response.calculate_content_length() if not response.is_streamed else "-",
            int((time.monotonic() - g.get("started", time.monotonic())) * 1000),
        )
        return response

    @app.errorhandler(ipc.RequestRejected)
    def rejected(exc: ipc.RequestRejected) -> tuple[Response, int]:
        return _error(str(exc), 400)

    @app.errorhandler(HTTPException)
    def http_error(exc: HTTPException) -> Response | tuple[Response, int]:
        if request.path.startswith("/api/"):
            return _error(exc.description or exc.name, exc.code or 500)
        return exc.get_response()

    @app.errorhandler(sqlite3.OperationalError)
    def db_unavailable(exc: sqlite3.OperationalError) -> tuple[Response, int]:
        log.warning("event=db_unavailable error=%r", str(exc))
        return _error("database is not available yet", 503)

    # -- pages and read API -------------------------------------------------------------

    @app.get("/")
    def index() -> str:
        return render_template(
            "index.html",
            app_version=build.display(),
            import_max_rows=csvfile.IMPORT_MAX_ROWS,
            import_max_kib=csvfile.IMPORT_MAX_BYTES // 1024,
        )

    @app.get("/health")
    def health() -> tuple[Response, int]:
        with connect_ro(config.db_path) as conn:
            conn.execute("SELECT 1 FROM worker_status LIMIT 1").fetchall()
        return jsonify({"status": "ok", "version": build.version}), 200

    @app.get("/metrics")
    def metrics_view() -> Response:
        with connect_ro(config.db_path) as conn:
            rows = queries.endpoints(conn, utc_now())
            status = queries.worker_status(conn)
        return Response(metrics.render(rows, status, build), content_type=metrics.CONTENT_TYPE)

    @app.get("/api/endpoints")
    def list_endpoints() -> Response:
        with connect_ro(config.db_path) as conn:
            rows = queries.endpoints(conn, utc_now())
            status = queries.worker_status(conn)
        return jsonify({"endpoints": rows, "worker": status})

    @app.get("/api/requests/<request_id>")
    def request_result(request_id: str) -> Response | tuple[Response, int]:
        if not ipc.is_request_id(request_id):
            return _error("invalid request id", 400)
        result = ipc.take_result(config.ipc_dir, request_id)
        if result is None:
            return jsonify({"status": "pending"}), 202
        return jsonify(result)

    # -- actions (request files) ---------------------------------------------------------

    @app.post("/api/endpoints")
    def add_endpoint() -> tuple[Response, int]:
        return submit("add_endpoint", _target_params(body()))

    @app.post("/api/endpoints/import")
    def import_endpoints() -> tuple[Response, int]:
        # The UI parses the CSV file and sends it in chunks of at most ipc.MAX_IMPORT_ROWS
        # rows; each chunk is one request file (roadmap D43).
        data = body()
        if set(data) != {"rows"} or not isinstance(data["rows"], list):
            raise ipc.RequestRejected('body must be {"rows": [...]}')
        rows = [_target_params(r if isinstance(r, dict) else {}) for r in data["rows"]]
        return submit("import_endpoints", {"rows": rows})

    @app.get("/api/endpoints/export.csv")
    def export_endpoints() -> Response:
        with connect_ro(config.db_path) as conn:
            rows = queries.export_rows(conn)
        name = f"ssl-monitor-endpoints-{utc_now():%Y%m%d}.csv"
        return Response(
            csvfile.export(rows),
            mimetype="text/csv",
            headers={"Content-Disposition": f'attachment; filename="{name}"'},
        )

    @app.patch("/api/endpoints/<int:endpoint_id>")
    def update_endpoint(endpoint_id: int) -> tuple[Response, int]:
        data = body()
        if set(data) != {"enabled"}:
            raise ipc.RequestRejected('body must be {"enabled": true|false}')
        return submit("update_endpoint", {"endpoint_id": endpoint_id, "enabled": data["enabled"]})

    @app.delete("/api/endpoints/<int:endpoint_id>")
    def delete_endpoint(endpoint_id: int) -> tuple[Response, int]:
        return submit("delete_endpoint", {"endpoint_id": endpoint_id})

    @app.post("/api/endpoints/<int:endpoint_id>/check")
    def check_endpoint(endpoint_id: int) -> tuple[Response, int]:
        return submit("check_endpoint", {"endpoint_id": endpoint_id})

    @app.post("/api/check")
    def adhoc_check() -> tuple[Response, int]:
        return submit("adhoc_check", _target_params(body()))

    @app.post("/api/test-email")
    def test_email() -> tuple[Response, int]:
        return submit("send_test_email", {})

    return app
