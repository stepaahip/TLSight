"""Prometheus text exposition built from the database, no client library (roadmap D7).

Final series (Phase 7, docs/metrics.md). Unknown values are absent, never 0. Only enabled
endpoints are exported (disabled ones are not checked, D38).
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from tlsight.common.clock import from_iso
from tlsight.common.version import BuildInfo

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"

_HELP = {
    "tlsight_build_info": ("gauge", "Build information of the web and worker components"),
    "ssl_cert_not_after_timestamp_seconds": (
        "gauge",
        "Certificate expiry (notAfter) from the last successful check, Unix time",
    ),
    "ssl_cert_days_left": ("gauge", "Whole days until certificate expiry, negative once expired"),
    "ssl_check_success": ("gauge", "1 if the last check succeeded, 0 if it failed"),
    "ssl_check_last_timestamp_seconds": ("gauge", "Time of the last check, Unix time"),
    "ssl_cert_trusted": (
        "gauge",
        "1 if the last successful check verified the chain and hostname, 0 if not",
    ),
    "tlsight_endpoints": ("gauge", "Endpoints by state"),
    "tlsight_alerts": ("gauge", "Alert emails in the database by delivery status"),
    "tlsight_email_alerts_enabled": (
        "gauge",
        "1 if the worker sends alert emails (EMAIL_ALERTS=on and SMTP set), 0 if not",
    ),
    "tlsight_worker_heartbeat_timestamp_seconds": ("gauge", "Last worker heartbeat, Unix time"),
    "tlsight_worker_last_cycle_timestamp_seconds": (
        "gauge",
        "End of the last completed check cycle, Unix time",
    ),
}


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _labels(labels: dict[str, str]) -> str:
    inner = ",".join(f'{k}="{_escape(v)}"' for k, v in labels.items())
    return "{" + inner + "}" if inner else ""


def _ts(text: str | None) -> int | None:
    return int(from_iso(text).timestamp()) if text else None


# Trust statuses with a definite answer; "error" (the verifying handshake failed) is unknown.
_TRUSTED = {"trusted": 1, "untrusted": 0, "hostname_mismatch": 0}
ALERT_STATUSES = ("pending", "sent", "failed")


def render(
    endpoints: Iterable[dict[str, Any]],
    status: dict[str, Any] | None,
    build: BuildInfo,
    alerts: dict[str, int] | None = None,
) -> str:
    samples: dict[str, list[tuple[dict[str, str], int | float]]] = {name: [] for name in _HELP}
    samples["tlsight_build_info"].append(
        ({"component": "web", "version": build.version, "commit": build.commit or ""}, 1)
    )
    if status and status.get("version"):
        samples["tlsight_build_info"].append(
            (
                {
                    "component": "worker",
                    "version": status["version"],
                    "commit": status.get("commit_sha") or "",
                },
                1,
            )
        )
    counts = {"enabled": 0, "disabled": 0}
    for ep in endpoints:
        counts["enabled" if ep["enabled"] else "disabled"] += 1
        if not ep["enabled"]:
            continue
        labels = {
            "endpoint_id": str(ep["id"]),
            "host": ep["host"],
            "port": str(ep["port"]),
            "connect_ip": ep["connect_ip"] or "",
        }
        if ep["last_checked_at"] is None:
            continue  # never checked: nothing is known
        samples["ssl_check_success"].append((labels, int(bool(ep["last_ok"]))))
        samples["ssl_check_last_timestamp_seconds"].append((labels, _ts(ep["last_checked_at"])))
        if ep["not_after_utc"]:
            samples["ssl_cert_not_after_timestamp_seconds"].append(
                (labels, _ts(ep["not_after_utc"]))
            )
            samples["ssl_cert_days_left"].append((labels, ep["days_left"]))
        trusted = _TRUSTED.get(ep.get("trust_status") or "")
        if ep["last_ok"] and trusted is not None:
            samples["ssl_cert_trusted"].append((labels, trusted))
    for state, count in counts.items():
        samples["tlsight_endpoints"].append(({"state": state}, count))
    if alerts is not None:
        for alert_status in ALERT_STATUSES:
            samples["tlsight_alerts"].append(
                ({"status": alert_status}, alerts.get(alert_status, 0))
            )
    if status and status.get("email_alerts") is not None:
        samples["tlsight_email_alerts_enabled"].append(({}, int(status["email_alerts"])))
    if status:
        samples["tlsight_worker_heartbeat_timestamp_seconds"].append(
            ({}, _ts(status["heartbeat_at"]))
        )
        if status["last_cycle_finished_at"]:
            samples["tlsight_worker_last_cycle_timestamp_seconds"].append(
                ({}, _ts(status["last_cycle_finished_at"]))
            )

    lines = []
    for name, (kind, help_text) in _HELP.items():
        if not samples[name]:
            continue
        lines.append(f"# HELP {name} {help_text}")
        lines.append(f"# TYPE {name} {kind}")
        lines.extend(f"{name}{_labels(labels)} {value}" for labels, value in samples[name])
    return "\n".join(lines) + "\n"
