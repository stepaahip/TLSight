"""Alert state machine (architecture §9). Pure functions: no DB, no network, no clock.

States: ok → expiring(threshold) → expired; error after N consecutive failed checks.

- Thresholds use crossing semantics (D16): the lowest threshold >= days left that was not yet
  alerted for this certificate fires, even if no check ran on the exact day. Several
  thresholds crossed at once produce one alert (the lowest).
- `expired` is sent once per certificate (D20).
- `error` is sent once after N consecutive failures (D36); a failure keeps what was already
  alerted for the certificate, so it is not repeated after the endpoint answers again.
- `recovery` is sent when a check is `ok` again after expiring, expired or error; a new
  certificate (fingerprint change, i.e. renewal) resets what was alerted.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime
from typing import Literal

type State = Literal["ok", "expiring", "expired", "error"]
type Kind = Literal["expiring", "expired", "error", "recovery"]


@dataclass(frozen=True, slots=True)
class AlertState:
    state: State = "ok"
    threshold_days: int | None = None  # lowest expiring threshold alerted for the certificate
    expired_alerted: bool = False
    fingerprint_sha256: str | None = None
    consecutive_failures: int = 0


@dataclass(frozen=True, slots=True)
class Observation:
    """What one check saw. `not_after_utc` and `fingerprint` are None when it failed."""

    ok: bool
    not_after_utc: datetime | None = None
    fingerprint_sha256: str | None = None
    error: str | None = None


@dataclass(frozen=True, slots=True)
class AlertEvent:
    kind: Kind
    threshold_days: int | None
    fingerprint_sha256: str | None
    days_left: int | None


def evaluate(
    previous: AlertState | None,
    observation: Observation,
    *,
    now: datetime,
    thresholds_days: tuple[int, ...],
    error_after_failures: int,
) -> tuple[AlertState, AlertEvent | None]:
    """Next state and at most one alert for this check."""
    prev = previous or AlertState()

    if not observation.ok:
        failures = prev.consecutive_failures + 1
        if prev.state != "error" and failures >= error_after_failures:
            state = replace(prev, state="error", consecutive_failures=failures)
            return state, AlertEvent("error", None, prev.fingerprint_sha256, None)
        return replace(prev, consecutive_failures=failures), None

    if observation.not_after_utc is None:
        raise ValueError("a successful observation needs not_after_utc")
    days_left = (observation.not_after_utc - now).days
    fingerprint = observation.fingerprint_sha256

    renewed = prev.fingerprint_sha256 is not None and fingerprint != prev.fingerprint_sha256
    threshold = None if renewed else prev.threshold_days
    expired_alerted = False if renewed else prev.expired_alerted
    was_bad = prev.state != "ok"

    event: AlertEvent | None = None
    if days_left < 0:
        state: State = "expired"
        if not expired_alerted:
            event = AlertEvent("expired", None, fingerprint, days_left)
            expired_alerted = True
    else:
        crossed = [t for t in thresholds_days if days_left <= t]
        if crossed:
            state = "expiring"
            lowest = min(crossed)
            if threshold is None or lowest < threshold:
                event = AlertEvent("expiring", lowest, fingerprint, days_left)
                threshold = lowest
        else:
            state = "ok"
            threshold, expired_alerted = None, False
            if was_bad:
                event = AlertEvent("recovery", None, fingerprint, days_left)

    return (
        AlertState(
            state=state,
            threshold_days=threshold,
            expired_alerted=expired_alerted,
            fingerprint_sha256=fingerprint,
            consecutive_failures=0,
        ),
        event,
    )


@dataclass(frozen=True, slots=True)
class EmailContext:
    endpoint_id: int
    host: str
    port: int
    connect_ip: str | None
    checked_at: str
    not_after_utc: str | None = None
    subject: str | None = None
    issuer: str | None = None
    serial_hex: str | None = None
    fingerprint_sha256: str | None = None
    connected_ip: str | None = None
    error: str | None = None
    consecutive_failures: int | None = None


def render_email(event: AlertEvent, ctx: EmailContext) -> tuple[str, str]:
    """English subject and plain-text body (D37)."""
    target = f"{ctx.host}:{ctx.port}" + (f" via {ctx.connect_ip}" if ctx.connect_ip else "")
    days = event.days_left
    match event.kind:
        case "expiring":
            unit = "day" if days == 1 else "days"
            subject = f"[SSL] Expiring in {days} {unit}: {target}"
            summary = (
                f"The certificate of {target} expires in {days} {unit} "
                f"(threshold {event.threshold_days} days)."
            )
        case "expired":
            subject = f"[SSL] EXPIRED: {target}"
            summary = f"The certificate of {target} has expired ({-days} days ago)."
        case "error":
            subject = f"[SSL] Check failing: {target}"
            summary = (
                f"The certificate of {target} could not be checked "
                f"{ctx.consecutive_failures} times in a row."
            )
        case "recovery":
            subject = f"[SSL] Recovered: {target}"
            summary = f"The check of {target} is OK again ({days} days left)."

    lines = [summary, "", f"Endpoint:     #{ctx.endpoint_id} {target}"]
    details = [
        ("Checked at", ctx.checked_at),
        ("Error", ctx.error),
        ("Expires", ctx.not_after_utc),
        ("Subject", ctx.subject),
        ("Issuer", ctx.issuer),
        ("Serial", ctx.serial_hex),
        ("SHA-256", ctx.fingerprint_sha256),
        ("Connected to", ctx.connected_ip),
    ]
    lines += [f"{label + ':':<13} {value}" for label, value in details if value]
    lines += ["", "-- ssl-expiry-monitor"]
    return subject, "\n".join(lines) + "\n"
