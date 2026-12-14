# Configuration

Environment variables of `web` and `worker` (parsed in `src/tlsight/common/config.py`).
Compose takes them from `.env` (template: `.env.example`) and passes each service only what it
needs: web gets no SMTP, network or secret settings. The legacy v0.1.x variables
(`SCHED_INTERVAL_SECONDS`, `FERNET_KEY`, `SMTP_PASSWORD`, `SMTP_STARTTLS`, `ENABLE_SCHEDULER`)
are no longer read: remove them from an old `.env` (see [legacy-notes.md](legacy-notes.md) §2).

Rules:

- Every value is validated at startup; an invalid value stops the process and the error lists
  **all** invalid variables.
- An empty value counts as unset (Compose `${VAR:-}` produces empty strings).
- Less safe options are opt-in and logged as WARNING at startup.
- Secrets are files in a volume of the worker, never environment variables.

## Common (web and worker)

| Variable | Default | Notes |
|---|---|---|
| `DB_PATH` | `/data/app.db` | absolute path; web opens it read-only and never creates it |
| `IPC_DIR` | `/ipc` | request/result files (architecture §5) |
| `LOG_DIR` | `/logs` | the log volume's mount point; must exist and be writable, otherwise the process exits |
| `LOG_LEVEL` | `INFO` | **Settings page** (web and worker together). `DEBUG`, `INFO`, `WARNING`, `ERROR`. A change on the page applies without a restart; lines written while a container starts use the `.env` value |
| `LOG_MAX_BYTES` | `10485760` (10 MB) | rotation size, 64 KiB … 1 GiB |
| `LOG_BACKUP_COUNT` | `5` | rotated files kept, 1 … 100 |
| `MAX_PENDING_REQUESTS` | `20` | request queue limit (web answers `429`, the worker answers extra files `rejected`) |
| `GIT_COMMIT`, `BUILD_DATE` | unset | set by the image build; shown in the first log line and UI |

## Web

| Variable | Default | Notes |
|---|---|---|
| `TRUSTED_HOSTS` | `127.0.0.1,localhost,[::1]` | allowed `Host` headers (port ignored); keep `localhost`, the health checks use it |

Web has no SMTP, network or secret settings by design.

## Worker

Variables marked **Settings page** can also be set in the UI (next section).

| Variable | Default | Notes |
|---|---|---|
| `CHECK_INTERVAL_SECONDS` | `43200` (12 h) | **Settings page** (in hours, 1 … 168). 60 s … 7 days (roadmap D27) |
| `CHECK_RETENTION_DAYS` | `365` | **Settings page**. Check history kept, 7 … 3650 days; deleted once a day and right after it is lowered on the Settings page; each endpoint's latest check is kept; unused certificates go with it (D46) |
| `RUN_ON_STARTUP` | `true` | check all endpoints right after start |
| `CONNECT_TIMEOUT_SECONDS` | `5` | TCP connect, 1 … 60 |
| `HANDSHAKE_TIMEOUT_SECONDS` | `5` | TLS handshake, 1 … 60 |
| `ALLOWED_PORTS` | `443,8443` | ports a check may connect to (D12) |
| `ALLOWED_PRIVATE_NETWORKS` | unset | **opt-in, WARNING**: comma-separated CIDRs of private networks checks may reach, e.g. `10.29.0.0/16,10.20.0.0/16` (D23). Only private networks; loopback, link-local, multicast and reserved are refused; a network that overlaps `DOCKER_SUBNETS` stops the worker |
| `DOCKER_SUBNETS` | `192.168.250.0/24,192.168.251.0/24,192.168.252.0/24` | the app's own Compose networks; Compose fills it from `APP_SUBNET`, `FRONTEND_SUBNET`, `EGRESS_SUBNET` (do not set it in `.env`) |
| `MAX_ENDPOINTS` | `1000` | total endpoints; add and CSV import beyond it are denied (1 … 100000) |
| `REQUEST_TTL_SECONDS` | `60` | older request files are rejected |
| `RESULT_TTL_SECONDS` | `120` | unread result files are deleted after this |
| `ALERT_THRESHOLDS_DAYS` | `30,14,7,1` | **Settings page**. Days before expiry (D16), 1 … 365 each |
| `ALERT_ERROR_AFTER_FAILURES` | `3` | consecutive failed checks before the `error` state (shown in the UI and metrics; no email, D45) |
| `THEME` | `system` | **Settings page**. UI colours: `system` (follows the browser), `light`, `dark`. Set on the worker: web has no settings of its own and reads the theme from the database |

### Settings page

**Settings** (next to *Metrics* on the main page) shows and changes these variables:
`THEME`, `CHECK_INTERVAL_SECONDS`, `CHECK_RETENTION_DAYS`, `EMAIL_ALERTS`, `SMTP_FROM`,
`ALERT_TO`, `ALERT_THRESHOLDS_DAYS`, `LOG_LEVEL` (roadmap D52).

- `.env` gives the default; a value saved on the page overrides it and is kept in the
  database (`ui_settings`), so it survives restarts and upgrades. Each field shows its source
  (*set here*, *from .env*, *default*); **Reset to .env** removes the saved value. It is
  shown only when `.env` sets the variable: otherwise a reset would fall back to the default
  or to nothing (e.g. no recipients), so change the value instead.
- The worker validates a saved value exactly like the environment variable (same ranges and
  formats) and applies it at once: a new check interval also moves the current wait, a lower
  retention deletes old checks right away. Every change is logged as
  `event=settings_changed key=... old=... new=...`. The page checks email addresses and the
  interval before sending; errors are shown under the field and next to **Save**.
- `LOG_LEVEL` is one level for web and worker. The worker applies it at once and logs
  `event=log_level_changed` as a WARNING; web picks it up with its next request (checked at
  most every 5 s). Lines written while a container starts use `.env`.
- If saved values no longer fit `.env` at startup (e.g. after a manual edit), the worker logs
  an ERROR `event=settings_invalid`, starts with `.env` alone and the page shows the reason.
- The SMTP connection (`SMTP_HOST`, `SMTP_PORT`, `SMTP_TLS`, `SMTP_USER`, the password file) is
  shown read-only and stays in `.env`; **Send test email** sends to the saved recipients.

### Email alerts (optional)

Email alerts are off by default. They are sent once they are switched on (`EMAIL_ALERTS`) and
`SMTP_HOST`, `SMTP_FROM` and `ALERT_TO` are set (and, with `SMTP_USER`, the password); nothing
else is needed to run TLSight without them. `SMTP_HOST` goes to `.env`; the sender, the recipients and
the on/off switch may be set there or on the Settings page. With `SMTP_HOST` but without a
sender or recipients the worker starts with email off and a WARNING. While email is off,
alerts are not queued (INFO `event=alert_skipped`), and switching it on later does not send
what happened meanwhile. The state is shown on the Settings and About pages and as
`tlsight_email_alerts_enabled` in `/metrics`.

| Variable | Default | Notes |
|---|---|---|
| `EMAIL_ALERTS` | `off` | **Settings page** ("Email alerts switch"). Off by default: switch it on once SMTP is set up. A switch only: emails are sent when it is `on` **and** SMTP is complete (host, sender, recipients and, with `SMTP_USER`, the password); the page shows the resulting state next to it. `off` pauses alert emails and keeps the SMTP settings; the test email is refused while alerts are off |
| `SMTP_HOST` | unset | unset → no alert emails (INFO `event=email_alerts state=off` at startup) |
| `SMTP_PORT` | `587` | |
| `SMTP_TLS` | `starttls` | `starttls` (587) or `ssl` (465). There is no plain-text mode: `none` stops the worker with an error, and a server that does not offer STARTTLS is refused. The server certificate is always verified |
| `SMTP_USER` | unset | login is skipped when unset (no password needed); when set, email alerts stay **off** until the password is stored (`state=off reason=SMTP_password_not_set` and WARNING `event=smtp_password_unusable` with the cause at startup) |
| `SMTP_PASSWORD_FILE` | `/run/secrets/smtp_password` | in the `smtp-secret` volume, mounted read-only into the worker only; set with `docker compose run --rm smtp-password` (below); read when sending. Change it only outside Compose |
| `SMTP_FROM` | unset | **Settings page**. Sender address; needed for email alerts |
| `ALERT_TO` | unset | **Settings page**. Comma-separated recipients; needed for email alerts |
| `SMTP_TIMEOUT_SECONDS` | `15` | |

Gmail: `SMTP_HOST=smtp.gmail.com`, `SMTP_PORT=587`, `SMTP_TLS=starttls`, `SMTP_USER=<address>`,
and an App Password (not the account password) stored with `docker compose run --rm smtp-password`.

## Compose only

| Variable | Default | Notes |
|---|---|---|
| `APP_PORT` | `8080` | host port of edge, always on `127.0.0.1` |
| `APP_SUBNET` | `192.168.250.0/24` | internal `app` network (edge and web) |
| `FRONTEND_SUBNET` | `192.168.251.0/24` | edge's network for the published port |
| `EGRESS_SUBNET` | `192.168.252.0/24` | worker's outbound network |
| `GIT_COMMIT`, `BUILD_DATE` | empty | build arguments of `docker-compose.dev.yml` (local builds, `docs/development.md`) |
| `COMPOSE_FILE` | unset | e.g. `docker-compose.yml:docker-compose.dev.yml` to build from a checkout by default |

## Host preparation

Nothing: no host directory is mounted into a container. Data, logs and the SMTP password are in
named volumes (`data`, `logs-web`, `logs-worker`, `smtp-secret`), which Docker creates with the
image's owner (UID 10001) for any host user, without sudo (roadmap D54, D55).

### SMTP password

Only for a server that needs a login (`SMTP_USER`; Gmail: an App Password, not the account
password). The password is asked twice and not echoed, so it goes neither to the screen nor to
the shell history; it is stored in the `smtp-secret` volume (mode `0400`, UID 10001), which the
worker mounts read-only:

```bash
docker compose run --rm smtp-password     # set or replace the password
docker compose up -d worker               # the worker checks it at startup
```

- From a file instead of the prompt (e.g. moving from the old `secrets/smtp_password`):
  `docker compose run --rm -T smtp-password < secrets/smtp_password`, then delete the file.
- Remove it: `docker compose run --rm smtp-password --remove`.
- The tool container has no network and only this volume; the password is never printed or
  logged. It is deleted with the volume (`docker compose down -v`).
