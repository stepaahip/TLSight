from datetime import datetime, timezone, timedelta
from typing import Optional

from app.db import get_conn, utc_now_iso
from app.mailer import send_email


EXPIRY_THRESHOLDS = [30, 20, 10, 5, 1]


def _get_last_check_before(conn, endpoint_id: int, checked_at_iso: str) -> Optional[dict]:
    row = conn.execute(
        """
        SELECT checked_at, days_left, expiry_utc, error
        FROM checks
        WHERE endpoint_id = ?
          AND checked_at < ?
        ORDER BY checked_at DESC
        LIMIT 1
        """,
        (endpoint_id, checked_at_iso),
    ).fetchone()
    return dict(row) if row else None


def _alert_exists_for_same_cert(conn, endpoint_id: int, kind: str, cert_expiry_utc: str) -> bool:
    row = conn.execute(
        """
        SELECT 1
        FROM alerts
        WHERE endpoint_id = ?
          AND kind = ?
          AND cert_expiry_utc = ?
        LIMIT 1
        """,
        (endpoint_id, kind, cert_expiry_utc),
    ).fetchone()
    return row is not None


def _get_last_alert(conn, endpoint_id: int, kind: str) -> Optional[dict]:
    row = conn.execute(
        """
        SELECT sent_at, cert_expiry_utc, days_left
        FROM alerts
        WHERE endpoint_id = ?
          AND kind = ?
        ORDER BY sent_at DESC
        LIMIT 1
        """,
        (endpoint_id, kind),
    ).fetchone()
    return dict(row) if row else None


def maybe_send_alert(endpoint_id: int, host: str, port: int, checked_at_iso: str) -> None:
    """
    Після того як ми записали checks (новий рядок),
    викликаємо це: воно вирішує чи треба слати лист.
    """
    with get_conn() as conn:
        last = conn.execute(
            """
            SELECT days_left, expiry_utc, issuer, subject, serial_number, san, error
            FROM checks
            WHERE endpoint_id = ?
            ORDER BY checked_at DESC
            LIMIT 1
            """,
            (endpoint_id,),
        ).fetchone()

        if not last:
            return

        # якщо перевірка впала з помилкою — поки не алертимо (можна буде додати потім)
        if last["error"]:
            return

        days_left = int(last["days_left"])
        expiry_utc = last["expiry_utc"]

        prev = _get_last_check_before(conn, endpoint_id, checked_at_iso)

        # ---- 1) recovered (було expired або error, стало OK)
        prev_was_bad = False
        if prev:
            if prev.get("error"):
                prev_was_bad = True
            elif prev.get("days_left") is not None and int(prev["days_left"]) < 0:
                prev_was_bad = True

        if prev_was_bad and days_left >= 0:
            kind = "recovered"
            # щоб не дублювати recovery на один і той же новий серт
            if expiry_utc and not _alert_exists_for_same_cert(conn, endpoint_id, kind, expiry_utc):
                subject = f"[SSL] RECOVERED: {host}:{port}"
                body = (
                    f"Host: {host}:{port}\n"
                    f"Status: OK (recovered)\n"
                    f"Days left: {days_left}\n"
                    f"Expiry UTC: {expiry_utc}\n"
                    f"Issuer: {last['issuer']}\n"
                    f"Subject: {last['subject']}\n"
                    f"Serial: {last['serial_number']}\n"
                    f"SAN: {last['san']}\n"
                )
                send_email(subject, body)
                conn.execute(
                    """
                    INSERT INTO alerts(endpoint_id, kind, sent_at, cert_expiry_utc, days_left, message)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (endpoint_id, kind, utc_now_iso(), expiry_utc, days_left, "recovered"),
                )

        # ---- 2) expiring warnings: 30/20/10/5/1 (1 раз на конкретний серт)
        if days_left in [30, 20, 10, 5, 1] and expiry_utc:
            kind = f"expiring_{days_left}"
            if not _alert_exists_for_same_cert(conn, endpoint_id, kind, expiry_utc):
                subject = f"[SSL] EXPIRING in {days_left}d: {host}:{port}"
                body = (
                    f"Host: {host}:{port}\n"
                    f"Status: EXPIRING\n"
                    f"Days left: {days_left}\n"
                    f"Expiry UTC: {expiry_utc}\n"
                    f"Issuer: {last['issuer']}\n"
                    f"Subject: {last['subject']}\n"
                    f"Serial: {last['serial_number']}\n"
                    f"SAN: {last['san']}\n"
                )
                send_email(subject, body)
                conn.execute(
                    """
                    INSERT INTO alerts(endpoint_id, kind, sent_at, cert_expiry_utc, days_left, message)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (endpoint_id, kind, utc_now_iso(), expiry_utc, days_left, "expiring"),
                )

        # ---- 3) expired reminders: раз на 7 днів
        if days_left < 0:
            kind = "expired"
            last_alert = _get_last_alert(conn, endpoint_id, kind)

            should_send = True
            if last_alert:
                sent_at = datetime.fromisoformat(last_alert["sent_at"])
                if sent_at.tzinfo is None:
                    sent_at = sent_at.replace(tzinfo=timezone.utc)

                if datetime.now(timezone.utc) - sent_at < timedelta(days=7):
                    should_send = False

            if should_send:
                subject = f"[SSL] EXPIRED: {host}:{port}"
                body = (
                    f"Host: {host}:{port}\n"
                    f"Status: EXPIRED\n"
                    f"Days left: {days_left}\n"
                    f"Expiry UTC: {expiry_utc}\n"
                    f"Issuer: {last['issuer']}\n"
                    f"Subject: {last['subject']}\n"
                    f"Serial: {last['serial_number']}\n"
                    f"SAN: {last['san']}\n"
                )
                send_email(subject, body)
                conn.execute(
                    """
                    INSERT INTO alerts(endpoint_id, kind, sent_at, cert_expiry_utc, days_left, message)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (endpoint_id, kind, utc_now_iso(), expiry_utc, days_left, "expired reminder"),
                )
