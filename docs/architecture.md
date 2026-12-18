# Architecture

## Overview

TLSight opens TLS connections to hosts entered by users and holds an SMTP password. It is
split into three containers so that a weakness in the part that faces the browser does not give
access to the network, the database or the password.

| Container | Does | Network | Database | Secrets |
|---|---|---|---|---|
| `edge` (HAProxy) | The only published port (`127.0.0.1:8080`), timeouts, request limits | `frontend` and the internal `app` | none | none |
| `web` (Flask, Gunicorn) | UI, read API, `/metrics`, `/health`, security headers. Turns actions into request files | `app` only, no internet | read-only | none |
| `worker` (Python) | Scheduled and requested checks, alerts, email, database changes | `egress`, outbound only | the only writer | SMTP password |

```text
browser ──► 127.0.0.1:8080 ──► edge ──► web ──► request files ──► worker ──► endpoints, SMTP
                                         ▲                           │
                                         └──── database (read-only) ◄┘
```

## Security model

| Risk | Control |
|---|---|
| A user points a check at internal services (SSRF) | The worker applies the target policy below on every check. web has no network to reach anything |
| The SMTP password is stolen through the UI | Only the worker can read the password. web never sees it |
| Monitoring is switched off silently | web cannot write to the database. Every action is a validated request, and deletions are logged |
| An exploit in web reaches the host network | web is on an internal network only and runs as non-root with a read-only filesystem and no capabilities |
| Another website triggers actions in the browser | `Host` allow list (`TRUSTED_HOSTS`) and a required `X-Requested-By` header on every change |

All containers run as a non-root user (`10001:10001` for web and worker, HAProxy's own user
for edge) with a read-only root filesystem, no Linux capabilities, `no-new-privileges` and
health checks. No host directory is mounted. Data, logs and the SMTP password are in named
volumes.

## Request files

web and worker do not talk over the network. For every action (add, check, delete, settings,
test email and others) web writes a small JSON file to the shared `ipc` volume and answers
`202` with a request ID. The worker reads the file, validates it, does the work and writes a
result file. The UI polls `GET /api/requests/<id>` until the result arrives.

The worker refuses and logs every file that does not pass validation:

- Size up to 4 KiB (32 KiB for a custom CA upload), valid JSON, no unknown keys.
- A UUID4 request ID, an action from a fixed list, every parameter with its exact type.
- Not older than 60 seconds, at most 20 waiting files.

## Target policy

Applied by the worker on every check, not only when an endpoint is added:

- The host name is resolved again for every check, and every address it resolves to is
  checked. The check connects to an address that passed the policy, so DNS cannot change the
  answer between the check and the connection.
- If any resolved address is refused, the whole check is refused.
- Loopback, link-local (including `169.254.169.254`), multicast and reserved addresses are
  always refused.
- Private networks are refused unless they are listed in `ALLOWED_PRIVATE_NETWORKS`. The
  subnets of TLSight's own containers can never be allowed.
- Only ports from `ALLOWED_PORTS` (default `443,8443`) are used.

A refused check is stored as a failed check with the reason, so it is visible in the UI and in
the metrics.

## TLS check

1. The worker connects to the validated address and sends the host name as SNI.
2. A first handshake without verification reads the certificate, even an expired or
   self-signed one.
3. A second handshake verifies the chain and the host name against the system CA store, or
   against the endpoint's custom CA only. Its result is the trust status: `trusted`,
   `untrusted`, `hostname_mismatch` or `error`, with the reason.
4. The chain as sent by the server and the verified chain are stored separately. The UI labels
   them as presented and verified.

An unverified certificate is never shown as trusted.

## Data

SQLite in the `data` volume, written only by the worker. web opens it read-only. Database
changes come with new versions as numbered migrations, and the worker backs up the database
before it applies them.

| Table | Content |
|---|---|
| `endpoints` | Host, port, connect IP, enabled. The ID never changes |
| `checks` | One row per check: result, error, addresses, validity, trust status, details |
| `certificates`, `check_certificates`, `chain_bundles` | Certificates and chains for the downloads |
| `endpoint_cas` | Custom CA certificates per endpoint |
| `alert_state`, `alerts_sent` | Alert state per endpoint and the emails sent |
| `ui_settings` | Values saved on the Settings page |
| `worker_status` | Heartbeat, version, last cycle, the effective settings |

Unknown values are stored as `NULL`, never as `0` or an empty string. Check history is kept for
`CHECK_RETENTION_DAYS`, and the latest check of each endpoint is always kept.

## Alerts

Each endpoint moves between the states `ok`, `expiring` (with the threshold), `expired` and
`error`.

- An email is sent when an endpoint reaches a lower threshold (30, 14, 7, 1 days by default) or
  expires. Each threshold is sent once per certificate. If several thresholds are crossed at
  once, only the lowest is sent.
- A recovery email is sent when a renewed certificate is valid again after an expiry alert.
- `error` (3 failed checks in a row by default) is shown in the UI and in the metrics, but not
  emailed.
- Alerts are queued in the same database transaction as the check and sent afterwards. A
  failed email is retried for 24 hours.
- Disabled endpoints are not checked and never alert.

## Logging

web and worker write each line to the container output and to rotated files in their own log
volume. Only the component itself writes to its volume. web also mounts the worker's log
volume read-only, to show it on the Logs page. edge logs only refused requests and errors. Each important event is one line with
`event=...` and its details. Secret-looking values and passwords in URLs are masked in logs,
results and API errors.
