"""Flask app factory. Gunicorn entry point: `tlsight.web.wsgi:app`.

Reads the database with `mode=ro` only; every action becomes a request file for the worker
(`202 {"request_id"}`), the UI polls `GET /api/requests/<id>` (architecture, "Request files").
Security (CLAUDE.md): TRUSTED_HOSTS, `X-Requested-By` on state-changing requests, JSON bodies
≤ 4 KiB, CSP without inline scripts or styles, Jinja2 auto-escaping.
"""

from __future__ import annotations

import logging
import sqlite3
import time
from typing import Any

from flask import Flask, Response, abort, g, jsonify, render_template, request, send_from_directory
from werkzeug.exceptions import HTTPException

from tlsight.common import ipc
from tlsight.common.clock import utc_now
from tlsight.common.config import WebConfig, load_web_config
from tlsight.common.db import connect_ro
from tlsight.common.logs import ACCESS_LOGGER, log_startup, setup_access_log, setup_logging
from tlsight.common.version import COPYRIGHT_HOLDER, FIRST_YEAR, PROJECT_URL, build_info
from tlsight.web import certfiles, csvfile, logview, metrics, queries, settings_view
from tlsight.web.loglevel import LogLevelSync

log = logging.getLogger("tlsight.web")
access_log = logging.getLogger(ACCESS_LOGGER)

REQUESTED_BY_HEADER = "X-Requested-By"
REQUESTED_BY_VALUE = "tlsight"
STATE_CHANGING = frozenset({"POST", "PUT", "PATCH", "DELETE"})
DEFAULT_PORT = 443

CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)
# The UI uses no powerful browser features. Clipboard writes need none of these.
PERMISSIONS_POLICY = (
    "accelerometer=(), autoplay=(), camera=(), display-capture=(), fullscreen=(), "
    "geolocation=(), gyroscope=(), magnetometer=(), microphone=(), midi=(), payment=(), "
    "publickey-credentials-get=(), screen-wake-lock=(), usb=(), xr-spatial-tracking=()"
)
SECURITY_HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp",  # all resources are same-origin
    "Permissions-Policy": PERMISSIONS_POLICY,
}


def _log_safe(value: str | None, limit: int = 200) -> str:
    """A client-supplied value for the access log, on one line: control characters (line
    breaks included) and quotes are escaped, so a request cannot forge or split log lines."""
    if value is None:
        return "-"
    text = value[:limit].replace("\\", "\\\\").replace("\r", "\\r").replace("\n", "\\n")
    text = text.replace('"', '\\"')
    return "".join(ch if ch.isprintable() else f"\\x{ord(ch):02x}" for ch in text)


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
        # Opened here, in the Gunicorn worker process (one writer per log file).
        setup_logging(config.log, "app.log")
        setup_access_log(config.log, "access.log")
        log_startup(log, "web", build)

    # No cookies or sessions to steal. Cross-site requests are blocked by the required
    # X-Requested-By header and JSON body on every state-changing route, plus TRUSTED_HOSTS.
    app = Flask(__name__, template_folder="templates", static_folder="static")  # NOSONAR
    app.config.update(
        TRUSTED_HOSTS=list(config.trusted_hosts),
        MAX_CONTENT_LENGTH=ipc.MAX_FILE_BYTES,
        JSON_SORT_KEYS=False,
        SEND_FILE_MAX_AGE_DEFAULT=0,
    )

    # LOG_LEVEL from the Settings page; only where this app owns the logging setup.
    level_sync = LogLevelSync(config.db_path) if configure_logging else None

    @app.before_request
    def sync_log_level() -> None:
        if level_sync is not None:
            level_sync.maybe_apply()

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
        # Bodies are ≤ 4 KiB, except those that may carry a custom CA file.
        if request.endpoint in ("add_endpoint", "set_endpoint_ca"):
            request.max_content_length = ipc.MAX_LARGE_FILE_BYTES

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
            _log_safe(request.headers.get("X-Forwarded-For", request.remote_addr), 100),
            _log_safe(request.method, 10),
            _log_safe(request.path),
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

    @app.context_processor
    def footer_values() -> dict[str, str]:
        year = utc_now().year
        years = str(FIRST_YEAR) if year <= FIRST_YEAR else f"{FIRST_YEAR}\u2013{year}"  # en dash
        return {
            "app_version": build.display(),
            "app_commit": build.commit or "",
            "project_url": PROJECT_URL,
            "copyright": f"© {years} {COPYRIGHT_HOLDER}",
            "theme": page_theme(),
        }

    def page_theme() -> str:
        """Theme from the Settings page; "system" until the worker reports one."""
        try:
            with connect_ro(config.db_path) as conn:
                return settings_view.theme(queries.settings(conn))
        except sqlite3.Error:
            return "system"

    @app.get("/settings")
    def settings_page() -> str:
        with connect_ro(config.db_path) as conn:
            data = queries.settings(conn)
        return render_template(
            "settings.html",
            sections=settings_view.sections(data) if data else None,
            smtp=(data or {}).get("smtp") or {},
            email_state=settings_view.email_state((data or {}).get("email_alerts")),
            email_on=(data or {}).get("email_alerts") == "on",
            error=(data or {}).get("error"),
        )

    @app.get("/about")
    def about() -> str:
        with connect_ro(config.db_path) as conn:
            status = queries.worker_status(conn)
        email = status.get("email_alerts") if status else None
        return render_template("about.html", email_alerts=email)

    @app.get("/")
    def index() -> str:
        return render_template(
            "index.html",
            import_max_rows=csvfile.IMPORT_MAX_ROWS,
            import_max_kib=csvfile.IMPORT_MAX_BYTES // 1024,
        )

    @app.get("/logs")
    def logs_page() -> str:
        return render_template("logs.html", levels=logview.LEVELS, limit=logview.DEFAULT_LIMIT)

    log_sources = logview.sources(config.log.dir, config.worker_log_dir)

    @app.get("/api/logs")
    def logs_api() -> Response | tuple[Response, int]:
        name = request.args.get("source", "worker")
        limit = request.args.get("limit", logview.DEFAULT_LIMIT, type=int)
        if name not in log_sources:
            return _error(f"source must be one of: {', '.join(log_sources)}", 400)
        if not 1 <= limit <= logview.MAX_LIMIT:
            return _error(f"limit must be 1-{logview.MAX_LIMIT}", 400)
        try:
            result = logview.read(log_sources[name], limit)
        except OSError as exc:
            log.warning("event=log_read_failed source=%s error=%r", name, exc.strerror)
            return _error("the log file cannot be read", 503)
        return jsonify({"source": name, **result})

    # Browsers ask for /favicon.ico on pages without an icon link (/metrics, JSON).
    @app.get("/favicon.ico")
    def favicon() -> Response:
        return send_from_directory(app.static_folder, "favicon.svg", mimetype="image/svg+xml")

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
            alerts = queries.alert_counts(conn)
        text = metrics.render(rows, status, build, alerts)
        return Response(text, content_type=metrics.CONTENT_TYPE)

    @app.get("/api/endpoints")
    def list_endpoints() -> Response:
        with connect_ro(config.db_path) as conn:
            rows = queries.endpoints(conn, utc_now())
            status = queries.worker_status(conn)
        return jsonify({"endpoints": rows, "worker": status})

    # -- endpoint page, history, downloads ------------------------------

    @app.get("/endpoints/<int:endpoint_id>")
    def endpoint_page(endpoint_id: int) -> str:
        with connect_ro(config.db_path) as conn:
            ep = queries.endpoint(conn, endpoint_id)
        if ep is None:
            abort(404)
        return render_template("endpoint.html", endpoint_id=endpoint_id)

    @app.get("/api/endpoints/<int:endpoint_id>")
    def endpoint_detail(endpoint_id: int) -> Response | tuple[Response, int]:
        """The endpoint and its latest check (or `?check=<id>`, a check from its history)."""
        check_id = request.args.get("check", type=int)
        now = utc_now()
        with connect_ro(config.db_path) as conn:
            ep = queries.endpoint(conn, endpoint_id)
            if ep is None:
                return _error("endpoint not found", 404)
            wanted = check_id or ep["latest_check_id"]
            detail = queries.check_detail(conn, endpoint_id, wanted, now) if wanted else None
            if check_id and detail is None:
                return _error("check not found for this endpoint", 404)
            status = queries.worker_status(conn, now)
        return jsonify({"endpoint": ep, "check": detail, "worker": status})

    @app.get("/api/endpoints/<int:endpoint_id>/checks")
    def endpoint_checks(endpoint_id: int) -> Response | tuple[Response, int]:
        limit = request.args.get("limit", 50, type=int)
        before = request.args.get("before", None, type=int)
        if not 1 <= limit <= queries.MAX_HISTORY_LIMIT:
            return _error(f"limit must be 1-{queries.MAX_HISTORY_LIMIT}", 400)
        with connect_ro(config.db_path) as conn:
            if queries.endpoint(conn, endpoint_id) is None:
                return _error("endpoint not found", 404)
            rows = queries.checks(conn, endpoint_id, utc_now(), limit=limit + 1, before=before)
        return jsonify({"checks": rows[:limit], "more": len(rows) > limit})

    def _attachment(data: bytes, name: str, mimetype: str) -> Response:
        return Response(
            data,
            mimetype=mimetype,
            headers={"Content-Disposition": f'attachment; filename="{name}"'},
        )

    @app.get("/endpoints/<int:endpoint_id>/checks/<int:check_id>/certs/<fingerprint>.<ext>")
    def download_certificate(endpoint_id: int, check_id: int, fingerprint: str, ext: str):
        if ext not in ("pem", "cer") or not certfiles.FINGERPRINT_RE.fullmatch(fingerprint):
            abort(404)
        with connect_ro(config.db_path) as conn:
            ep = queries.endpoint(conn, endpoint_id)
            der = queries.certificate_der(conn, endpoint_id, check_id, fingerprint)
            detail = queries.check_detail(conn, endpoint_id, check_id, utc_now()) if der else None
        if ep is None or der is None or detail is None:
            abort(404)
        positions = [
            c["position"]
            for kind in queries.CHAIN_KINDS
            for c in detail["chains"][kind]
            if c["fingerprint_sha256"] == fingerprint
        ]
        name = certfiles.cert_name(ep["host"], min(positions, default=0), fingerprint)
        if ext == "pem":
            return _attachment(certfiles.pem(der), f"{name}.pem", "application/x-pem-file")
        return _attachment(der, f"{name}.cer", "application/pkix-cert")

    @app.get("/endpoints/<int:endpoint_id>/checks/<int:check_id>/chain/<kind>.<ext>")
    def download_chain(endpoint_id: int, check_id: int, kind: str, ext: str):
        if kind not in queries.CHAIN_KINDS or ext not in ("pem", "p7b", "zip"):
            abort(404)
        with connect_ro(config.db_path) as conn:
            ep = queries.endpoint(conn, endpoint_id)
            found = ep and queries.check_detail(conn, endpoint_id, check_id, utc_now())
            chain = queries.chain_der(conn, check_id, kind) if found else []
            p7b = queries.chain_p7b(conn, check_id, kind) if found else None
        if not chain:
            abort(404)
        base = f"{certfiles.safe_name(ep['host'])}-{kind}"
        if ext == "pem":
            data = b"".join(certfiles.pem(der) for _, der in chain)
            return _attachment(data, f"{base}-fullchain.pem", "application/x-pem-file")
        if ext == "p7b":
            if p7b is None:
                abort(404)
            return _attachment(p7b, f"{base}.p7b", "application/x-pkcs7-certificates")
        data = certfiles.chain_zip(ep["host"], kind, chain, p7b, utc_now())
        return _attachment(data, f"{base}.zip", "application/zip")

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
        # Optional ca_b64: a custom CA set with the endpoint, before its first check.
        data = body()
        ca_b64 = data.pop("ca_b64", None)
        params = _target_params(data)
        if ca_b64 is not None:
            params["ca_b64"] = ca_b64
        return submit("add_endpoint", params)

    @app.post("/api/endpoints/import")
    def import_endpoints() -> tuple[Response, int]:
        # The UI parses the CSV file and sends it in chunks of at most ipc.MAX_IMPORT_ROWS
        # rows; each chunk is one request file.
        data = body()
        if set(data) != {"rows"} or not isinstance(data["rows"], list):
            raise ipc.RequestRejected('body must be {"rows": [...]}')
        rows = [_target_params(r if isinstance(r, dict) else {}) for r in data["rows"]]
        return submit("import_endpoints", {"rows": rows})

    @app.post("/api/endpoints/<int:endpoint_id>/ca")
    def set_endpoint_ca(endpoint_id: int) -> tuple[Response, int]:
        # The view name "set_endpoint_ca" raises the body limit to 32 KiB (start_timer).
        data = body()
        if set(data) != {"data_b64"}:
            raise ipc.RequestRejected('body must be {"data_b64": "<base64 of a PEM or DER file>"}')
        return submit("set_endpoint_ca", {"endpoint_id": endpoint_id, "data_b64": data["data_b64"]})

    @app.delete("/api/endpoints/<int:endpoint_id>/ca")
    def clear_endpoint_ca(endpoint_id: int) -> tuple[Response, int]:
        return submit("clear_endpoint_ca", {"endpoint_id": endpoint_id})

    @app.get("/endpoints/<int:endpoint_id>/ca/<fingerprint>.pem")
    def download_custom_ca(endpoint_id: int, fingerprint: str) -> Response:
        if not certfiles.FINGERPRINT_RE.fullmatch(fingerprint):
            abort(404)
        with connect_ro(config.db_path) as conn:
            ep = queries.endpoint(conn, endpoint_id)
            der = queries.custom_ca_der(conn, endpoint_id, fingerprint) if ep else None
        if ep is None or der is None:
            abort(404)
        name = f"{certfiles.safe_name(ep['host'])}-custom-ca-{fingerprint[:8]}.pem"
        return _attachment(certfiles.pem(der), name, "application/x-pem-file")

    @app.get("/api/endpoints/export.csv")
    def export_endpoints() -> Response:
        with connect_ro(config.db_path) as conn:
            rows = queries.export_rows(conn)
        name = f"tlsight-endpoints-{utc_now():%Y%m%d}.csv"
        return Response(
            csvfile.export(rows),
            mimetype="text/csv",
            headers={"Content-Disposition": f'attachment; filename="{name}"'},
        )

    @app.patch("/api/endpoints/<int:endpoint_id>")
    def update_endpoint(endpoint_id: int) -> tuple[Response, int]:
        data = body()
        if set(data) == {"enabled"}:
            return submit(
                "update_endpoint", {"endpoint_id": endpoint_id, "enabled": data["enabled"]}
            )
        if set(data) == {"connect_ip"}:
            # Empty or null removes the connect IP: the host is resolved by DNS again.
            ip = data["connect_ip"]
            if isinstance(ip, str):
                ip = ip.strip() or None
            return submit("set_connect_ip", {"endpoint_id": endpoint_id, "connect_ip": ip})
        raise ipc.RequestRejected(
            'body must be {"enabled": true|false} or {"connect_ip": "IP"|null}'
        )

    @app.delete("/api/endpoints/<int:endpoint_id>")
    def delete_endpoint(endpoint_id: int) -> tuple[Response, int]:
        return submit("delete_endpoint", {"endpoint_id": endpoint_id})

    @app.post("/api/endpoints/<int:endpoint_id>/check")
    def check_endpoint(endpoint_id: int) -> tuple[Response, int]:
        return submit("check_endpoint", {"endpoint_id": endpoint_id})

    # -- bulk actions; the UI sends larger selections in chunks of ipc.MAX_BULK_IDS ----

    def _ids_body(*extra: str) -> dict[str, Any]:
        data = body()
        if set(data) != {"endpoint_ids", *extra}:
            fields = ", ".join(f'"{name}": ...' for name in ("endpoint_ids", *extra))
            raise ipc.RequestRejected(f"body must be {{{fields}}}")
        return data

    @app.post("/api/endpoints/check")
    def check_endpoints() -> tuple[Response, int]:
        return submit("check_endpoints", {"endpoint_ids": _ids_body()["endpoint_ids"]})

    @app.post("/api/endpoints/check-all")
    def check_all() -> tuple[Response, int]:
        return submit("check_all", {})

    @app.post("/api/endpoints/enabled")
    def update_endpoints() -> tuple[Response, int]:
        data = _ids_body("enabled")
        return submit(
            "update_endpoints", {"endpoint_ids": data["endpoint_ids"], "enabled": data["enabled"]}
        )

    @app.post("/api/endpoints/delete")
    def delete_endpoints() -> tuple[Response, int]:
        return submit("delete_endpoints", {"endpoint_ids": _ids_body()["endpoint_ids"]})

    @app.post("/api/check")
    def adhoc_check() -> tuple[Response, int]:
        return submit("adhoc_check", _target_params(body()))

    @app.post("/api/settings")
    def set_settings() -> tuple[Response, int]:
        # {"values": {KEY: "value" | null}}: null resets KEY to its .env value.
        data = body()
        if set(data) != {"values"}:
            raise ipc.RequestRejected('body must be {"values": {"KEY": "value" | null}}')
        return submit("set_settings", {"values": data["values"]})

    @app.post("/api/test-email")
    def test_email() -> tuple[Response, int]:
        return submit("send_test_email", {})

    return app
