# Configuration

Environment variables of `web` and `worker` (parsed in `src/ssl_monitor/common/config.py`).
Compose takes them from `.env` (template: `.env.example`) and passes each service only what it
needs: web gets no SMTP, network or secret settings. The legacy v0.1.x variables
(`SCHED_INTERVAL_SECONDS`, `FERNET_KEY`, `SMTP_PASSWORD`, `SMTP_STARTTLS`, `ENABLE_SCHEDULER`)
are no longer read: remove them from an old `.env` (see [legacy-notes.md](legacy-notes.md) §2).

Rules:

- Every value is validated at startup; an invalid value stops the process and the error lists
  **all** invalid variables.
- An empty value counts as unset (Compose `${VAR:-}` produces empty strings).
- Less safe options are opt-in and logged as WARNING at startup.
- Secrets are files (Docker secrets), never environment variables.

## Common (web and worker)

| Variable | Default | Notes |
|---|---|---|
| `DB_PATH` | `/data/app.db` | absolute path; web opens it read-only and never creates it |
| `IPC_DIR` | `/ipc` | request/result files (architecture §5) |
| `LOG_DIR` | `/logs` | must exist and be writable, otherwise the process exits |
| `LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR` |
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

| Variable | Default | Notes |
|---|---|---|
| `CHECK_INTERVAL_SECONDS` | `43200` (12 h) | 60 s … 7 days (roadmap D27) |
| `CHECK_RETENTION_DAYS` | `365` | check history kept, 7 … 3650 days; deleted once a day, each endpoint's latest check is kept; unused certificates go with it (D46) |
| `RUN_ON_STARTUP` | `true` | check all endpoints right after start |
| `CONNECT_TIMEOUT_SECONDS` | `5` | TCP connect, 1 … 60 |
| `HANDSHAKE_TIMEOUT_SECONDS` | `5` | TLS handshake, 1 … 60 |
| `ALLOWED_PORTS` | `443,8443` | ports a check may connect to (D12) |
| `ALLOWED_PRIVATE_NETWORKS` | unset | **opt-in, WARNING**: comma-separated CIDRs of private networks checks may reach, e.g. `10.29.0.0/16,10.20.0.0/16` (D23). Only private networks; loopback, link-local, multicast and reserved are refused; a network that overlaps `DOCKER_SUBNETS` stops the worker |
| `DOCKER_SUBNETS` | `192.168.250.0/24,192.168.251.0/24,192.168.252.0/24` | the app's own Compose networks; Compose fills it from `APP_SUBNET`, `FRONTEND_SUBNET`, `EGRESS_SUBNET` (do not set it in `.env`) |
| `MAX_ENDPOINTS` | `1000` | total endpoints; add and CSV import beyond it are denied (1 … 100000) |
| `REQUEST_TTL_SECONDS` | `60` | older request files are rejected |
| `RESULT_TTL_SECONDS` | `120` | unread result files are deleted after this |
| `ALERT_THRESHOLDS_DAYS` | `30,14,7,1` | days before expiry (D16) |
| `ALERT_ERROR_AFTER_FAILURES` | `3` | consecutive failed checks before the `error` state (shown in the UI and metrics; no email, D45) |

### SMTP

| Variable | Default | Notes |
|---|---|---|
| `SMTP_HOST` | unset | unset → no email (WARNING at startup) |
| `SMTP_PORT` | `587` | |
| `SMTP_TLS` | `starttls` | `starttls` (587), `ssl` (465), `none` (**WARNING**: clear text) |
| `SMTP_USER` | unset | login is skipped when unset; when set, an empty password file is an error |
| `SMTP_PASSWORD_FILE` | `/run/secrets/smtp_password` | Docker secret file; read by the worker only, when sending |
| `SMTP_FROM` | unset | required with `SMTP_HOST` |
| `ALERT_TO` | unset | comma-separated recipients; required with `SMTP_HOST` |
| `SMTP_TIMEOUT_SECONDS` | `15` | |

Gmail: `SMTP_HOST=smtp.gmail.com`, `SMTP_PORT=587`, `SMTP_TLS=starttls`, `SMTP_USER=<address>`,
and an App Password in `secrets/smtp_password` (not the account password).

## Compose only

| Variable | Default | Notes |
|---|---|---|
| `APP_PORT` | `8080` | host port of edge, always on `127.0.0.1` |
| `APP_SUBNET` | `192.168.250.0/24` | internal `app` network (edge and web) |
| `FRONTEND_SUBNET` | `192.168.251.0/24` | edge's network for the published port |
| `EGRESS_SUBNET` | `192.168.252.0/24` | worker's outbound network |
| `GIT_COMMIT`, `BUILD_DATE` | empty | build arguments: `GIT_COMMIT=$(git rev-parse --short HEAD) BUILD_DATE=$(date -u +%Y-%m-%dT%H:%M:%SZ) docker compose up -d --build` |

## Host preparation (once)

Containers run as UID 10001 (edge: image user). Bind mounts keep host ownership, so the log
directories and the secret file must belong to UID 10001; your group keeps read access
(setgid on the directories), so logs are readable without sudo.

```bash
# log directories: owner 10001, your group, new files inherit the group
sudo install -d -o 10001 -g "$(id -g)" -m 2750 logs/web logs/worker

# SMTP password (Gmail: an App Password, not the account password); not echoed, not in history
install -d -m 0700 secrets
( umask 077; read -rsp 'SMTP password: ' p; printf '%s' "$p" > secrets/smtp_password ); echo
sudo chown 10001:"$(id -g)" secrets/smtp_password && sudo chmod 0440 secrets/smtp_password
```

Without SMTP create an empty file the same way (`: > secrets/smtp_password`): Compose needs the
file to exist. To replace the password: `sudo rm secrets/smtp_password`, repeat the commands,
then `docker compose up -d --force-recreate worker`.
