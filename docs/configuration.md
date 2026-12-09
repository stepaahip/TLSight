# Configuration

Environment variables of the new `web` and `worker` (Phase 2 onwards; parsed in
`src/ssl_monitor/common/config.py`). The legacy v0.1.x variables are listed in
[legacy-notes.md](legacy-notes.md) §2 and in `.env.example` until the switch (Phase 2, step 2g).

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
| `MAX_PENDING_REQUESTS` | `20` | request queue limit (web answers `429`, worker drops extra files) |
| `GIT_COMMIT`, `BUILD_DATE` | unset | set by the image build; shown in the first log line and UI |

## Web

| Variable | Default | Notes |
|---|---|---|
| `TRUSTED_HOSTS` | `127.0.0.1,localhost,[::1]` | allowed `Host` headers (Phase 4) |

Web has no SMTP, network or secret settings by design.

## Worker

| Variable | Default | Notes |
|---|---|---|
| `CHECK_INTERVAL_SECONDS` | `43200` (12 h) | 60 s … 7 days (roadmap D27) |
| `RUN_ON_STARTUP` | `true` | check all endpoints right after start |
| `CONNECT_TIMEOUT_SECONDS` | `5` | TCP connect, 1 … 60 |
| `HANDSHAKE_TIMEOUT_SECONDS` | `5` | TLS handshake, 1 … 60 |
| `ALLOWED_PORTS` | `443,8443` | ports a check may connect to (D12) |
| `ALLOWED_PRIVATE_NETWORKS` | unset | **opt-in, WARNING**: comma-separated CIDRs of private networks checks may reach, e.g. `10.29.0.0/16,10.30.0.0/16` (D23). Only private networks; loopback, link-local, multicast and reserved are refused |
| `REQUEST_TTL_SECONDS` | `60` | older request files are rejected |
| `RESULT_TTL_SECONDS` | `120` | unread result files are deleted after this |
| `ALERT_THRESHOLDS_DAYS` | `30,14,7,1` | days before expiry (D16) |
| `ALERT_ERROR_AFTER_FAILURES` | `3` | consecutive failed checks before an error alert |

### SMTP

| Variable | Default | Notes |
|---|---|---|
| `SMTP_HOST` | unset | unset → no email (WARNING at startup) |
| `SMTP_PORT` | `587` | |
| `SMTP_TLS` | `starttls` | `starttls` (587), `ssl` (465), `none` (**WARNING**: clear text) |
| `SMTP_USER` | unset | login is skipped when unset |
| `SMTP_PASSWORD_FILE` | `/run/secrets/smtp_password` | Docker secret file; read by the worker only, when sending |
| `SMTP_FROM` | unset | required with `SMTP_HOST` |
| `ALERT_TO` | unset | comma-separated recipients; required with `SMTP_HOST` |
| `SMTP_TIMEOUT_SECONDS` | `15` | |

Gmail: `SMTP_HOST=smtp.gmail.com`, `SMTP_PORT=587`, `SMTP_TLS=starttls`, `SMTP_USER=<address>`,
and an App Password in `secrets/smtp_password` (not the account password).
