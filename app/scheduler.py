import os
import time

from app.db import init_db, get_conn, utc_now_iso
from app.ssl_check import check_ssl_cert


def run_all_checks():
    with get_conn() as conn:
        endpoints = conn.execute(
            "SELECT id, host, port, connect_ip FROM endpoints WHERE enabled = 1 ORDER BY id"
        ).fetchall()

    print(f"[scheduler] checking {len(endpoints)} endpoints", flush=True)

    for ep in endpoints:
        endpoint_id = ep["id"]
        host = ep["host"]
        port = ep["port"]
        connect_ip = ep["connect_ip"]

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
                        utc_now_iso(),
                        result.days_left,
                        result.expiry_utc,
                        result.issuer,
                        result.subject,
                        result.serial_number,
                        ",".join(result.san),
                    ),
                )

            print(f"[scheduler] OK {host}:{port} days_left={result.days_left}", flush=True)

        except Exception as e:
            with get_conn() as conn:
                conn.execute(
                    "INSERT INTO checks (endpoint_id, checked_at, error) VALUES (?, ?, ?)",
                    (endpoint_id, utc_now_iso(), str(e)),
                )
            print(f"[scheduler] FAIL {host}:{port} error={e}", flush=True)


def main():
    init_db()

    interval_seconds = int(os.getenv("SCHED_INTERVAL_SECONDS", "300"))
    run_on_startup = os.getenv("RUN_ON_STARTUP", "1") == "1"

    print(f"[scheduler] started, interval={interval_seconds}s, run_on_startup={run_on_startup}", flush=True)

    if run_on_startup:
        run_all_checks()

    while True:
        time.sleep(interval_seconds)
        run_all_checks()


if __name__ == "__main__":
    main()