import logging
import os
import time
from logging.handlers import RotatingFileHandler

from flask import Flask, Response, jsonify, render_template, request
from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, Gauge, generate_latest

from app.db import get_conn, init_db, utc_now_iso
from app.ssl_check import check_ssl_cert, describe_check_error
from app.version import version_string

# ---------- Logging ----------


def setup_file_logging(app: Flask) -> None:
    log_dir = os.getenv("LOG_DIR", "/logs")
    os.makedirs(log_dir, exist_ok=True)

    log_path = os.path.join(log_dir, "app.log")

    handler = RotatingFileHandler(log_path, maxBytes=5_000_000, backupCount=3)
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    handler.setFormatter(formatter)
    handler.setLevel(logging.INFO)

    app.logger.setLevel(logging.INFO)
    app.logger.addHandler(handler)
    app.logger.propagate = False

    app.logger.info("File logging initialized")


# ---------- Prometheus metrics (build-on-request from DB) ----------


def build_metrics_from_db() -> bytes:
    """
    Metrics are not kept as global state. On every GET /metrics:
      - read endpoints + their latest check from the DB
      - build a registry of gauges
      - return generate_latest()
    Simple and stable for 10-15 endpoints.
    """
    reg = CollectorRegistry()

    # Days left for the latest check (or -1 if unknown)
    g_days_left = Gauge(
        "ssl_cert_days_left",
        "Days left until certificate expiry (latest check)",
        ["endpoint_id", "host", "port", "connect_ip"],
        registry=reg,
    )

    # Expiry timestamp in UTC seconds (0 if unknown)
    g_expiry_ts = Gauge(
        "ssl_cert_expiry_timestamp",
        "Certificate expiry time as UTC unix timestamp (latest check)",
        ["endpoint_id", "host", "port", "connect_ip"],
        registry=reg,
    )

    # 1 if last check OK, 0 if last check failed or no data
    g_last_check_ok = Gauge(
        "ssl_cert_last_check_ok",
        "Whether the latest check succeeded (1=ok, 0=fail/none)",
        ["endpoint_id", "host", "port", "connect_ip"],
        registry=reg,
    )

    # last check time in UTC seconds (0 if never)
    g_last_check_ts = Gauge(
        "ssl_cert_last_check_timestamp",
        "Latest check time as UTC unix timestamp",
        ["endpoint_id", "host", "port", "connect_ip"],
        registry=reg,
    )

    # DB query: endpoints + their last check row
    query = """
    SELECT
      e.id, e.host, e.port, e.connect_ip,
      c.checked_at AS last_checked_at,
      c.days_left  AS last_days_left,
      c.expiry_utc AS last_expiry_utc,
      c.error      AS last_error,
      (
        SELECT COUNT(*)
        FROM checks cc
        WHERE cc.endpoint_id = e.id AND cc.error IS NOT NULL
      ) AS error_count
    FROM endpoints e
    LEFT JOIN checks c
      ON c.endpoint_id = e.id
     AND c.checked_at = (
        SELECT MAX(checked_at)
        FROM checks
        WHERE endpoint_id = e.id
     )
    WHERE e.enabled = 1
    ORDER BY e.id
    """

    with get_conn() as conn:
        rows = conn.execute(query).fetchall()

    for r in rows:
        endpoint_id = str(r["id"])
        host = r["host"]
        port = str(r["port"])
        connect_ip = r["connect_ip"] or ""

        labels = (endpoint_id, host, port, connect_ip)

        # days left
        days_left = r["last_days_left"]
        if days_left is None:
            g_days_left.labels(*labels).set(-1)
        else:
            g_days_left.labels(*labels).set(int(days_left))

        # last check ok
        if r["last_checked_at"] is None:
            g_last_check_ok.labels(*labels).set(0)
            g_last_check_ts.labels(*labels).set(0)
        else:
            ok = 0 if r["last_error"] else 1
            g_last_check_ok.labels(*labels).set(ok)

            # checked_at is ISO string from utc_now_iso(); we parse crudely:
            # expected "YYYY-MM-DDTHH:MM:SS+00:00" or "...Z" depending on your helper.
            # To keep it simple and not add dependencies, we'll handle two common cases.
            checked_at = r["last_checked_at"]
            ts = 0
            try:
                # Example: 2026-02-22T03:47:31+00:00
                import datetime as _dt

                ts = int(_dt.datetime.fromisoformat(checked_at.replace("Z", "+00:00")).timestamp())
            except Exception:
                ts = 0
            g_last_check_ts.labels(*labels).set(ts)

        # expiry timestamp
        expiry_utc = r["last_expiry_utc"]
        exp_ts = 0
        if expiry_utc:
            try:
                import datetime as _dt

                exp_ts = int(
                    _dt.datetime.fromisoformat(expiry_utc.replace("Z", "+00:00")).timestamp()
                )
            except Exception:
                exp_ts = 0
        g_expiry_ts.labels(*labels).set(exp_ts)

    # Failed checks as a gauge, not a counter: a counter rebuilt from the DB on every
    # scrape cannot be set, only incremented, which would inflate it on each scrape.
    g_errors_count = Gauge(
        "ssl_cert_check_errors_count",
        "Number of failed checks recorded in DB (cumulative count)",
        ["endpoint_id", "host", "port", "connect_ip"],
        registry=reg,
    )
    for r in rows:
        endpoint_id = str(r["id"])
        host = r["host"]
        port = str(r["port"])
        connect_ip = r["connect_ip"] or ""
        labels = (endpoint_id, host, port, connect_ip)
        g_errors_count.labels(*labels).set(int(r["error_count"] or 0))

    return generate_latest(reg)


# ---------- App ----------


def create_app() -> Flask:
    app = Flask(__name__, template_folder="templates")
    setup_file_logging(app)
    init_db()

    @app.get("/")
    def index():
        return render_template("index.html", app_version=version_string())

    @app.get("/health")
    def health():
        return {"status": "ok", "version": version_string()}

    @app.get("/metrics")
    def metrics():
        t0 = time.time()
        payload = build_metrics_from_db()
        app.logger.info(
            f"metrics: served in {int((time.time() - t0) * 1000)}ms bytes={len(payload)}"
        )
        return Response(payload, mimetype=CONTENT_TYPE_LATEST)

    @app.get("/api/endpoints")
    def api_list_endpoints():
        t0 = time.time()
        app.logger.info("api_endpoints: start")

        query = """
        SELECT
          e.id, e.host, e.port, e.connect_ip, e.enabled, e.created_at,
          c.checked_at AS last_checked_at,
          c.days_left  AS last_days_left,
          c.issuer     AS last_issuer,
          c.subject    AS last_subject,
          c.serial_number AS last_serial_number,
          c.san        AS last_san,
          c.error      AS last_error
        FROM endpoints e
        LEFT JOIN checks c
          ON c.endpoint_id = e.id
         AND c.checked_at = (
            SELECT MAX(checked_at)
            FROM checks
            WHERE endpoint_id = e.id
         )
        ORDER BY e.id ASC
        """

        with get_conn() as conn:
            rows = conn.execute(query).fetchall()

        app.logger.info(
            f"api_endpoints: db_done rows={len(rows)} in {int((time.time() - t0) * 1000)}ms"
        )

        endpoints = []
        for r in rows:
            endpoints.append(
                {
                    "id": r["id"],
                    "host": r["host"],
                    "port": r["port"],
                    "connect_ip": r["connect_ip"],
                    "enabled": bool(r["enabled"]),
                    "created_at": r["created_at"],
                    "last_checked_at": r["last_checked_at"],
                    "last_days_left": r["last_days_left"],
                    "last_issuer": r["last_issuer"],
                    "last_subject": r["last_subject"],
                    "last_serial_number": r["last_serial_number"],
                    "last_san": (r["last_san"].split(",") if r["last_san"] else []),
                    "last_error": r["last_error"],
                }
            )

        app.logger.info(f"api_endpoints: end total={int((time.time() - t0) * 1000)}ms")
        return jsonify({"endpoints": endpoints})

    @app.post("/api/endpoints")
    def api_create_endpoint():
        data = request.get_json(silent=True) or {}

        # Hostnames are case-insensitive; a trailing dot is the same name.
        host = str(data.get("host") or "").strip().lower().rstrip(".")
        if not host:
            return jsonify({"error": "host is required"}), 400

        try:
            port = int(data.get("port", 443))
        except TypeError, ValueError:
            return jsonify({"error": "port must be an integer"}), 400

        connect_ip = data.get("connect_ip")
        if connect_ip:
            connect_ip = str(connect_ip).strip() or None

        with get_conn() as conn:
            # Same host + port + connect IP is a duplicate; another connect IP is a different
            # backend server and allowed. Enforced by a UNIQUE constraint from Phase 2.
            existing = conn.execute(
                """
                SELECT id FROM endpoints
                WHERE lower(rtrim(host, '.')) = ? AND port = ? AND connect_ip IS ?
                """,
                (host, port, connect_ip),
            ).fetchone()
            if existing:
                target = f"{host}:{port}" + (f" via {connect_ip}" if connect_ip else "")
                app.logger.info(
                    f"endpoint: duplicate rejected {target} existing_id={existing['id']}"
                )
                return jsonify(
                    {"error": f"{target} is already monitored", "existing_id": existing["id"]}
                ), 409

            cur = conn.execute(
                """
                INSERT INTO endpoints (host, port, connect_ip, enabled, created_at)
                VALUES (?, ?, ?, 1, ?)
                """,
                (host, port, connect_ip, utc_now_iso()),
            )

        app.logger.info(f"endpoint: created host={host} port={port} connect_ip={connect_ip or ''}")
        return jsonify({"status": "created", "id": cur.lastrowid}), 201

    @app.delete("/api/endpoints/<int:endpoint_id>")
    def api_delete_endpoint(endpoint_id: int):
        with get_conn() as conn:
            ep = conn.execute(
                "SELECT id, host, port FROM endpoints WHERE id = ?",
                (endpoint_id,),
            ).fetchone()

            if not ep:
                return jsonify({"error": "endpoint not found"}), 404

            conn.execute("DELETE FROM checks WHERE endpoint_id = ?", (endpoint_id,))
            conn.execute("DELETE FROM endpoints WHERE id = ?", (endpoint_id,))

        app.logger.info(f"endpoint: deleted id={endpoint_id} host={ep['host']} port={ep['port']}")
        return jsonify({"status": "deleted", "id": endpoint_id})

    @app.post("/api/run/<int:endpoint_id>")
    def api_run_check(endpoint_id: int):
        with get_conn() as conn:
            ep = conn.execute(
                "SELECT id, host, port, connect_ip FROM endpoints WHERE id = ?",
                (endpoint_id,),
            ).fetchone()

            if not ep:
                return jsonify({"error": "endpoint not found"}), 404

            host = ep["host"]
            port = ep["port"]
            connect_ip = ep["connect_ip"]

            try:
                result = check_ssl_cert(host=host, port=port, connect_ip=connect_ip, timeout=5)

                conn.execute(
                    """
                    INSERT INTO checks (
                      endpoint_id, checked_at, days_left, expiry_utc, issuer, subject,
                      serial_number, san, error
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)
                    """,
                    (
                        endpoint_id,
                        utc_now_iso(),
                        result.days_left,
                        result.expiry_utc,
                        result.issuer,
                        result.subject,
                        result.serial_number,
                        ",".join(result.san),
                    ),
                )

                app.logger.info(
                    f"check: ok endpoint_id={endpoint_id} host={host}:{port}"
                    f" days_left={result.days_left}"
                )
                return jsonify({"status": "ok"})

            except Exception as e:
                message = describe_check_error(e)
                conn.execute(
                    "INSERT INTO checks (endpoint_id, checked_at, error) VALUES (?, ?, ?)",
                    (endpoint_id, utc_now_iso(), message),
                )

                app.logger.warning(
                    f"check: fail endpoint_id={endpoint_id} host={host}:{port}"
                    f" error={message!r} exc={e!r}"
                )
                # 502: the check itself worked, the remote endpoint failed.
                return jsonify({"error": message, "host": host, "port": port}), 502

    @app.get("/api/check")
    def api_check():
        host = request.args.get("host", "").strip()
        if not host:
            return jsonify({"error": "host is required"}), 400

        port_str = request.args.get("port", "443").strip()
        try:
            port = int(port_str)
        except ValueError:
            return jsonify({"error": "port must be an integer"}), 400

        connect_ip = request.args.get("connect_ip")
        if connect_ip:
            connect_ip = connect_ip.strip() or None

        try:
            result = check_ssl_cert(host=host, port=port, connect_ip=connect_ip, timeout=5)
            return jsonify(result.__dict__)
        except Exception as e:
            app.logger.warning(f"adhoc_check: fail host={host}:{port} exc={e!r}")
            return jsonify({"error": describe_check_error(e), "host": host, "port": port}), 502

    return app


# Gunicorn entry point
app = create_app()
