import os
from flask import Flask, jsonify, request
from apscheduler.schedulers.background import BackgroundScheduler

from app.ssl_check import check_ssl_cert


def create_app() -> Flask:
    app = Flask(__name__)

    @app.get("/health")
    def health():
        return {"status": "ok"}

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
            result = check_ssl_cert(host=host, port=port, connect_ip=connect_ip)
            # dataclass -> dict:
            return jsonify(result.__dict__)
        except Exception as e:
            # Для MVP — просто віддамо текст помилки (потім зробимо красивіші помилки)
            return jsonify({"error": str(e)}), 500

    return app


def start_scheduler(app: Flask) -> BackgroundScheduler:
    interval_seconds = int(os.getenv("SCHED_INTERVAL_SECONDS", "300"))

    scheduler = BackgroundScheduler(daemon=True)

    def tick():
        # В реальному коді тут буде:
        # 1) взяти список endpoint-ів з БД
        # 2) перевірити
        # 3) записати results
        # 4) відправити алерти
        app.logger.info("Scheduler tick: (placeholder)")

    scheduler.add_job(tick, "interval", seconds=interval_seconds)
    scheduler.start()
    return scheduler

app = create_app()
start_scheduler(app)

if __name__ == "__main__":
    # Важливо: debug=False, щоб Flask reloader не стартував scheduler двічі
    app.run(host="0.0.0.0", port=8000, debug=False)
