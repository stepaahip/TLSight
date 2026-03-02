import os
import time

from app.db import init_db, get_conn, utc_now_iso
from app.ssl_check import check_ssl_cert
from app.mailer import bootstrap_smtp_settings_from_env
from app.alerts import maybe_send_alert


def run_all_checks() -> None:
    with get_conn() as conn:
        endpoints = conn.execute(
            "SELECT id, host, port, connect_ip FROM endpoints WHERE enabled = 1 ORDER BY id"
        ).fetchall()

    print(f"[scheduler] checking {len(endpoints)} endpoints")

    for ep in endpoints:
        endpoint_id = ep["id"]
        host = ep["host"]
        port = ep["port"]
        connect_ip = ep["connect_ip"]

        checked_at = utc_now_iso()

        try:
            result = check_ssl_cert(host=host, port=port, connect_ip=connect_ip, timeout=5)

            with get_conn() as conn:
                conn.execute(
                    """
                    INSERT INTO checks (
                      endpoint_id, checked_at, days_left, expiry_utc, issuer, subject, serial_number, san, error
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)
                    """,
                    (
                        endpoint_id,
                        checked_at,
                        result.days_left,
                        result.expiry_utc,
                        result.issuer,
                        result.subject,
                        result.serial_number,
                        ",".join(result.san),
                    ),
                )

            print(f"[scheduler] OK {host}:{port} days_left={result.days_left}")

            # ✅ тут приймаємо рішення по листам
            try:
                maybe_send_alert(endpoint_id, host, port, checked_at)
            except Exception as e:
                # не валимо scheduler через email проблеми
                print(f"[scheduler] ALERT ERROR {host}:{port} err={e}")

        except Exception as e:
            with get_conn() as conn:
                conn.execute(
                    "INSERT INTO checks (endpoint_id, checked_at, error) VALUES (?, ?, ?)",
                    (endpoint_id, checked_at, str(e)),
                )
            print(f"[scheduler] FAIL {host}:{port} error={e}")


def main() -> None:
    init_db()

    # ✅ беремо SMTP конфіг з ENV і кладемо в settings (пароль шифруємо)
    bootstrap_smtp_settings_from_env()

    interval_seconds = int(os.getenv("SCHED_INTERVAL_SECONDS", "3600"))
    run_on_startup = os.getenv("RUN_ON_STARTUP", "1") == "1"

    print(f"[scheduler] started, interval={interval_seconds}s, run_on_startup={run_on_startup}")

    if run_on_startup:
        run_all_checks()

    while True:
        time.sleep(interval_seconds)
        run_all_checks()


if __name__ == "__main__":
    main()
