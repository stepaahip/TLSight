"""SMTP delivery (worker only). The password is read from the secret file at send time.

Errors are raised as MailError with a short text that never contains the password.
The SMTP server certificate is verified (default context): unlike endpoint checks, here the
worker sends credentials.
"""

from __future__ import annotations

import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from tlsight.common.config import SmtpConfig


class MailError(Exception):
    """Sending failed; the message is safe to log and store."""


def _password(smtp: SmtpConfig) -> str | None:
    if not smtp.user:
        return None
    try:
        with open(smtp.password_file, encoding="utf-8") as f:
            password = f.read().strip()
    except OSError as exc:
        # No ":" right after the path: "…/smtp_password: X" would be masked as a secret value
        raise MailError(
            f"SMTP password file {smtp.password_file} is not readable ({exc.strerror})"
        ) from None
    if not password:
        # Fail before connecting: a server would only answer "530 authentication required".
        raise MailError(f"SMTP_USER is set but the password file {smtp.password_file} is empty")
    return password


def password_problem(smtp: SmtpConfig) -> str | None:
    """Why the password file cannot be used (checked at startup), or None. Never the password."""
    try:
        _password(smtp)
    except MailError as exc:
        return str(exc)
    return None


def _tls_context() -> ssl.SSLContext:
    """Verifying context (system CAs, host name check); tests trust their own CA here."""
    return ssl.create_default_context()


def send(smtp: SmtpConfig, subject: str, body: str) -> None:
    if not smtp.enabled:
        raise MailError("SMTP is not configured (SMTP_HOST, SMTP_FROM, ALERT_TO)")
    password = _password(smtp)

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = smtp.mail_from
    message["To"] = ", ".join(smtp.alert_to)
    message["Date"] = formatdate(usegmt=True)
    message["Message-ID"] = make_msgid(domain=(smtp.mail_from or "localhost").split("@")[-1])
    message.set_content(body)

    context = _tls_context()
    try:
        if smtp.tls == "ssl":
            client: smtplib.SMTP = smtplib.SMTP_SSL(
                smtp.host, smtp.port, timeout=smtp.timeout_seconds, context=context
            )
        else:
            client = smtplib.SMTP(smtp.host, smtp.port, timeout=smtp.timeout_seconds)
        with client:
            client.ehlo()
            if smtp.tls != "ssl":  # never plain text: STARTTLS is required (roadmap D52)
                client.starttls(context=context)
                client.ehlo()
            if password is not None:
                client.login(smtp.user, password)
            client.send_message(message)
    except smtplib.SMTPAuthenticationError as exc:
        raise MailError(f"SMTP authentication failed ({exc.smtp_code})") from None
    except smtplib.SMTPResponseException as exc:
        raise MailError(f"SMTP error {exc.smtp_code}") from None
    except smtplib.SMTPException as exc:
        raise MailError(f"SMTP error: {type(exc).__name__}") from None
    except ssl.SSLError as exc:
        raise MailError(f"SMTP TLS error: {exc.reason or type(exc).__name__}") from None
    except OSError as exc:
        raise MailError(f"SMTP connection failed: {exc.strerror or type(exc).__name__}") from None
