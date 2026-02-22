import os
import time
import logging
from logging.handlers import RotatingFileHandler

from flask import Flask, jsonify, request, render_template, g

from app.ssl_check import check_ssl_cert
from app.db import init_db, get_conn, utc_now_iso


def setup_file_logging(app: Flask) -> None:
    """
    Пише логи у файл /logs/app.log (або LOG_DIR/app.log).
    Файл буде ротуватися, щоб не роздувати диск.
    """
    log_dir = os.getenv("LOG_DIR", "/logs")
    os.makedirs(log_dir, exist_ok=True)

    log_path = os.path.join(log_dir, "app.log")

    handler = RotatingFileHandler(
        log_path,
        maxBytes=5_000_000,   # ~5MB
        backupCount=3
    )
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    handler.setFormatter(formatter)
    handler.setLevel(logging.INFO)

    app.logger.setLevel(logging.INFO)
    app.logger.addHandler(handler)

    # Щоб не дублювалося в stderr/stdout (інколи gunicorn сам логить)
    app.logger.propagate = False

    app.logger.info("File logging initialized")


def create_app() -> Flask:
    app = Flask(__name__, template_folder="templates")
    setup_file_logging(app)
    init_db()

    # ---- request timing middleware ----

    @app.before_request
    def _before_request():
        g._start = time.time()

    @app.after_request
    def _after_request(resp):
        start = getattr(g, "_start", None)
        elapsed_ms = int((time.time() - start) * 1000) if start else -1

        app.logger.info(
            f'{request.remote_addr} "{request.method} {request.path}" {resp.status_code} {elapsed_ms}ms'
        )
        return resp

    # ---- routes ----

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/health")
    def health():
        return {"status": "ok"}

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
          c.san        AS last_san
        FROM endpoints e
        LEFT JOIN checks c
          ON c.endpoint_id = e.id
         AND c.checked_at = (
            SELECT MAX(checked_at)
            FROM checks
            WHERE endpoint_id = e.id
         )
        ORDER BY e.id DESC
        """

        try:
            with get_conn() as conn:
                rows = conn.execute(query).fetchall()
        except Exception as e:
            app.logger.exception(f"api_endpoints: DB error: {e}")
            return jsonify({"error": str(e)}), 500

        db_ms = int((time.time() - t0) * 1000)
        app.logger.info(f"api_endpoints: db_done rows={len(rows)} in {db_ms}ms")

        endpoints = []
        for r in rows:
            endpoints.append({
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
            })

        total_ms = int((time.time() - t0) * 1000)
        app.logger.info(f"api_endpoints: end total={total_ms}ms")

        return jsonify({"endpoints": endpoints})

    @app.post("/api/endpoints")
    def api_create_endpoint():
        data = request.get_json(silent=True) or {}

        host = (data.get("host") or "").strip()
        if not host:
            return jsonify({"error": "host is required"}), 400

        try:
            port = int(data.get("port", 443))
        except ValueError:
            return jsonify({"error": "port must be an integer"}), 400

        connect_ip = data.get("connect_ip")
        if connect_ip:
            connect_ip = str(connect_ip).strip() or None

        with get_conn() as conn:
            conn.execute(
                """
                INSERT INTO endpoints (host, port, connect_ip, enabled, created_at)
                VALUES (?, ?, ?, 1, ?)
                """,
                (host, port, connect_ip, utc_now_iso()),
            )

        return jsonify({"status": "created"})

    @app.post("/api/run/<int:endpoint_id>")
    def api_run_check(endpoint_id: int):
        with get_conn() as conn:
            ep = conn.execute(
                "SELECT id, host, port, connect_ip FROM endpoints WHERE id = ?",
                (endpoint_id,),
            ).fetchone()

            if not ep:
                return jsonify({"error": "endpoint not found"}), 404

            try:
                result = check_ssl_cert(
                    host=ep["host"],
                    port=ep["port"],
                    connect_ip=ep["connect_ip"],
                    timeout=5,
                )

                conn.execute(
                    """
                    INSERT INTO checks (
                      endpoint_id, checked_at, days_left, expiry_utc, issuer, subject, serial_number, san, error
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

                return jsonify({"status": "ok"})

            except Exception as e:
                conn.execute(
                    "INSERT INTO checks (endpoint_id, checked_at, error) VALUES (?, ?, ?)",
                    (endpoint_id, utc_now_iso(), str(e)),
                )
                return jsonify({"error": str(e)}), 500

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
            return jsonify({"error": str(e)}), 500

    return app


# потрібно gunicorn'у
app = create_app()