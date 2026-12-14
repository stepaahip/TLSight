# Metrics

`GET /metrics` (through edge: `http://127.0.0.1:8080/metrics`, also the "Metrics ↗" link in the
UI) serves the Prometheus text format, built by web from the database on every scrape. There is
no client library and no state in web (roadmap D7).

Rules:

- Unknown values are **absent**, never `0` or `-1` (an endpoint that was never checked has no
  series; a failed check has no expiry series).
- Only enabled endpoints are exported; disabled ones are not checked (D38).
- The legacy v0.1.x names (`ssl_cert_expiry_timestamp`, `ssl_cert_last_check_ok`, ...) are gone
  without aliases (D17); nothing consumed them.

## Series

Endpoint labels: `endpoint_id`, `host`, `port`, `connect_ip` (`""` when the endpoint has none).
`endpoint_id` is stable; renaming nothing changes it.

| Series | Type | Labels | Value |
|---|---|---|---|
| `ssl_cert_not_after_timestamp_seconds` | gauge | endpoint | expiry (notAfter) from the last successful check, Unix time |
| `ssl_cert_days_left` | gauge | endpoint | whole days until expiry, negative once expired |
| `ssl_cert_trusted` | gauge | endpoint | `1` chain and hostname verified (system CAs, or the endpoint's custom CA), `0` untrusted or hostname mismatch; absent when the check failed or the verifying handshake itself failed |
| `ssl_check_success` | gauge | endpoint | `1` last check succeeded, `0` failed |
| `ssl_check_last_timestamp_seconds` | gauge | endpoint | time of the last check, Unix time |
| `tlsight_endpoints` | gauge | `state` = `enabled` / `disabled` | number of endpoints |
| `tlsight_alerts` | gauge | `status` = `pending` / `sent` / `failed` | alert emails in the database (deleted with their endpoint) |
| `tlsight_email_alerts_enabled` | gauge | – | `1` when the worker sends alert emails (switched on, `.env` or the Settings page, and SMTP host, sender, recipients and, with `SMTP_USER`, the password set), `0` when not; absent until the worker reports |
| `tlsight_worker_heartbeat_timestamp_seconds` | gauge | – | last worker heartbeat (every 30 s), Unix time |
| `tlsight_worker_last_cycle_timestamp_seconds` | gauge | – | end of the last completed check cycle, Unix time |
| `tlsight_build_info` | gauge | `component` = `web` / `worker`, `version`, `commit` | `1`; the worker series comes from its last start |

Days left in `ssl_cert_days_left` are computed at scrape time from the stored expiry; for
alerting prefer `ssl_cert_not_after_timestamp_seconds - time()`.

## Example alert rules

```yaml
groups:
  - name: tlsight
    rules:
      - alert: CertificateExpiresSoon
        expr: ssl_cert_not_after_timestamp_seconds - time() < 14 * 86400
        for: 1h
        labels: { severity: warning }
        annotations:
          summary: "{{ $labels.host }}:{{ $labels.port }} expires in {{ $value | humanizeDuration }}"

      - alert: CertificateExpired
        expr: ssl_cert_not_after_timestamp_seconds - time() < 0
        labels: { severity: critical }

      - alert: CertificateNotTrusted
        expr: ssl_cert_trusted == 0
        for: 1h
        labels: { severity: warning }

      - alert: EndpointCheckFailing
        expr: ssl_check_success == 0
        for: 3h
        labels: { severity: warning }

      - alert: EndpointNotCheckedRecently
        expr: time() - ssl_check_last_timestamp_seconds > 25 * 3600
        labels: { severity: warning }

      - alert: SslMonitorWorkerSilent
        expr: time() - tlsight_worker_heartbeat_timestamp_seconds > 180
        labels: { severity: critical }

      - alert: SslMonitorWorkerMissing
        expr: absent(tlsight_worker_heartbeat_timestamp_seconds)
        for: 10m
        labels: { severity: critical }

      - alert: SslMonitorAlertEmailFailed
        expr: increase(tlsight_alerts{status="failed"}[1h]) > 0
        labels: { severity: warning }
        annotations:
          summary: "An alert email was given up after 24 h of retries; see the worker log"
```

`EndpointNotCheckedRecently` allows two missed cycles of the default `CHECK_INTERVAL_SECONDS`
(43200, 12 h); scale it with the interval.
