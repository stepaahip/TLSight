from datetime import timedelta

import pytest

from tests.conftest import NOW
from tlsight.worker.alerts import (
    AlertEvent,
    AlertState,
    EmailContext,
    Observation,
    evaluate,
    render_email,
)

THRESHOLDS = (30, 14, 7, 1)


def ok(days, fp="A"):
    return Observation(
        ok=True, not_after_utc=NOW + timedelta(days=days, hours=1), fingerprint_sha256=fp
    )


FAIL = Observation(ok=False, error="Connection timed out")


def step(prev, obs):
    return evaluate(prev, obs, now=NOW, thresholds_days=THRESHOLDS, error_after_failures=3)


def run(*observations):
    state, events = None, []
    for obs in observations:
        state, event = step(state, obs)
        events.append(
            event.kind + (f":{event.threshold_days}" if event.threshold_days else "")
            if event
            else None
        )
    return state, events


def test_first_check_ok_sends_nothing():
    state, events = run(ok(90))

    assert events == [None]
    assert state == AlertState("ok", None, False, "A", 0)


def test_thresholds_fire_once_each_in_order():
    _, events = run(ok(31), ok(30), ok(29), ok(14), ok(13), ok(7), ok(1), ok(0))

    assert events == [
        None,
        "expiring:30",
        None,
        "expiring:14",
        None,
        "expiring:7",
        "expiring:1",
        None,
    ]


def test_missed_day_still_alerts_crossing():
    """D16: no check on day 30 (service down): day 25 still alerts the 30 threshold."""
    _, events = run(ok(40), ok(25))

    assert events == [None, "expiring:30"]


def test_several_thresholds_crossed_at_once_alert_the_lowest():
    _, events = run(ok(40), ok(5))

    assert events == [None, "expiring:7"]


def test_expired_once():
    """D20: one email when expired, no reminders."""
    state, events = run(ok(3), ok(-1), ok(-2), ok(-30))

    assert events == ["expiring:7", "expired", None, None]
    assert state.state == "expired"


def test_renewal_sends_recovery_and_resets():
    state, events = run(ok(5), ok(89, fp="B"))

    assert events == ["expiring:7", "recovery"]
    assert state == AlertState("ok", None, False, "B", 0)


def test_renewal_after_expiry():
    _, events = run(ok(-1), ok(90, fp="B"))

    assert events == ["expired", "recovery"]


def test_renewal_with_short_new_certificate_alerts_again():
    _, events = run(ok(5), ok(20, fp="B"))

    assert events == ["expiring:7", "expiring:30"]


def test_error_state_after_three_failures_sends_no_email():
    """D45: only certificate expiry is emailed; the error state is shown in the UI."""
    state, events = run(ok(90), FAIL, FAIL, FAIL, FAIL, FAIL)

    assert events == [None, None, None, None, None, None]
    assert state.state == "error"
    assert state.consecutive_failures == 5


def test_two_failures_do_not_alert_and_reset_on_success():
    state, events = run(FAIL, FAIL, ok(90), FAIL, FAIL)

    assert events == [None, None, None, None, None]
    assert state.consecutive_failures == 2


def test_no_recovery_email_after_error_alone():
    state, events = run(ok(90), FAIL, FAIL, FAIL, ok(90))

    assert events == [None, None, None, None, None]
    assert state.state == "ok"


def test_recovery_after_expiry_alert_even_with_an_error_between():
    """Renewal after a 14-day alert sends recovery, also when the host failed meanwhile."""
    _, events = run(ok(14), FAIL, FAIL, FAIL, ok(90, fp="B"))

    assert events == ["expiring:14", None, None, None, "recovery"]


def test_error_keeps_alerted_threshold():
    """An outage in the middle does not repeat the 14-day alert for the same certificate."""
    _, events = run(ok(14), FAIL, FAIL, FAIL, ok(13), ok(7))

    assert events == ["expiring:14", None, None, None, None, "expiring:7"]


def test_error_keeps_expired_flag():
    _, events = run(ok(-1), FAIL, FAIL, FAIL, ok(-2))

    assert events == ["expired", None, None, None, None]


def test_restart_continues_from_stored_state():
    state, _ = run(ok(20))
    restored = AlertState(**{f: getattr(state, f) for f in state.__slots__})

    _, event = step(restored, ok(19))

    assert event is None


def test_success_without_not_after_is_a_bug():
    with pytest.raises(ValueError, match="not_after_utc"):
        step(None, Observation(ok=True))


@pytest.mark.parametrize(
    ("event", "subject"),
    [
        (AlertEvent("expiring", 14, "A", 13), "[TLSight] Expiring in 13 days: example.test:443"),
        (AlertEvent("expiring", 1, "A", 1), "[TLSight] Expiring in 1 day: example.test:443"),
        (AlertEvent("expired", None, "A", -2), "[TLSight] EXPIRED: example.test:443"),
        (AlertEvent("recovery", None, "B", 89), "[TLSight] Recovered: example.test:443"),
    ],
)
def test_render_email(event, subject):
    ctx = EmailContext(
        endpoint_id=3,
        host="example.test",
        port=443,
        connect_ip=None,
        checked_at="2026-12-09T10:00:00Z",
        not_after_utc="2026-12-22T10:00:00Z",
        issuer="CN=Test CA",
    )

    got_subject, body = render_email(event, ctx)

    assert got_subject == subject
    assert "Endpoint:     #3 example.test:443" in body
    assert "Issuer:       CN=Test CA" in body
    assert "None" not in body


def test_render_email_with_connect_ip():
    ctx = EmailContext(1, "example.test", 8443, "192.0.2.1", "2026-12-09T10:00:00Z")

    subject, _ = render_email(AlertEvent("expired", None, None, -1), ctx)

    assert subject == "[TLSight] EXPIRED: example.test:8443 via 192.0.2.1"
