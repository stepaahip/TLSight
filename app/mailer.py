import os
import smtplib
from email.message import EmailMessage
from typing import Optional

from cryptography.fernet import Fernet

from app.db import get_setting, set_setting


def _get_fernet() -> Fernet:
    key = os.getenv("FERNET_KEY", "").strip()
    if not key:
        raise RuntimeError("FERNET_KEY is not set")
    return Fernet(key.encode())


def encrypt_secret(plain: str) -> str:
    f = _get_fernet()
    return f.encrypt(plain.encode()).decode()


def decrypt_secret(token: str) -> str:
    f = _get_fernet()
    return f.decrypt(token.encode()).decode()


def bootstrap_smtp_settings_from_env() -> None:
    """
    Дуже простий MVP:
    якщо SMTP_* є в ENV — записуємо їх в settings.
    Пароль шифруємо.
    """
    host = os.getenv("SMTP_HOST", "").strip()
    user = os.getenv("SMTP_USER", "").strip()
    password = os.getenv("SMTP_PASSWORD", "").strip()
    mail_from = os.getenv("SMTP_FROM", "").strip()
    alert_to = os.getenv("ALERT_TO", "").strip()

    if host:
        set_setting("smtp_host", host)

    port = os.getenv("SMTP_PORT", "587").strip()
    if port:
        set_setting("smtp_port", port)

    starttls = os.getenv("SMTP_STARTTLS", "1").strip()
    set_setting("smtp_starttls", starttls)

    if user:
        set_setting("smtp_user", user)

    if password:
        set_setting("smtp_password_enc", encrypt_secret(password))

    if mail_from:
        set_setting("smtp_from", mail_from)

    if alert_to:
        set_setting("alert_to", alert_to)


def send_email(subject: str, body: str) -> None:
    """
    Відправляє лист використовуючи налаштування з settings.
    """
    smtp_host = get_setting("smtp_host")
    smtp_port = int(get_setting("smtp_port") or "587")
    smtp_user = get_setting("smtp_user")
    smtp_from = get_setting("smtp_from")
    alert_to = get_setting("alert_to")

    starttls = (get_setting("smtp_starttls") or "1") == "1"

    if not smtp_host or not smtp_from or not alert_to:
        raise RuntimeError("SMTP is not configured (smtp_host/smtp_from/alert_to required)")

    smtp_password_enc = get_setting("smtp_password_enc")
    smtp_password: Optional[str] = None
    if smtp_password_enc:
        smtp_password = decrypt_secret(smtp_password_enc)

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = smtp_from
    msg["To"] = alert_to
    msg.set_content(body)

    with smtplib.SMTP(smtp_host, smtp_port, timeout=15) as s:
        s.ehlo()
        if starttls:
            s.starttls()
            s.ehlo()

        if smtp_user and smtp_password:
            s.login(smtp_user, smtp_password)

        s.send_message(msg)
