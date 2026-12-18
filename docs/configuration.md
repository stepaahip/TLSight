# Configuration

TLSight is configured with environment variables in `.env` (template: `env.example` in the
release, `.env.example` in the repository). Compose passes each container only the variables
it needs. After a change, run `docker compose up -d` so that the containers are recreated
(`restart` keeps the old values).

Every value is checked at startup. An invalid value stops the container, and the error lists
all invalid variables. An empty value counts as unset. Options that weaken security are off by
default and logged as a WARNING when they are used.

## Settings page

**Settings** in the header of the main page changes these values without a restart:

| Variable | Default | Meaning |
|---|---|---|
| `THEME` | `system` | UI colours: `system` (follows the browser), `light` or `dark` |
| `CHECK_INTERVAL_SECONDS` | `43200` (12 h) | Time between two check cycles, 60 s to 7 days. The page shows it in hours |
| `CHECK_RETENTION_DAYS` | `365` | Check history kept, 7 to 3650 days. The latest check of each endpoint is always kept |
| `EMAIL_ALERTS` | `off` | Alert emails on or off (see [Email alerts](#email-alerts)) |
| `SMTP_FROM` | unset | Sender address of alert emails |
| `ALERT_TO` | unset | Recipients, comma-separated |
| `ALERT_THRESHOLDS_DAYS` | `30,14,7,1` | Days before expiry that send an alert, 1 to 365 each |
| `LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING` or `ERROR`, for web and worker together |

`.env` gives the starting value. A value saved on the page overrides it and is kept in the
database, so it survives restarts and upgrades. Each field shows where its value comes from.
**Reset to .env** removes the saved value and appears only when `.env` sets the variable.

The worker validates a saved value with the same rules as the environment variable and applies
it at once. A new interval also moves the time of the next cycle, and a lower retention deletes
old checks right away. Each change is logged as `event=settings_changed`.

If a saved value no longer fits after a change of `.env`, the worker ignores the saved values,
logs an ERROR `event=settings_invalid` and the page shows the reason.

## Checks

| Variable | Default | Meaning |
|---|---|---|
| `RUN_ON_STARTUP` | `true` | Check all endpoints right after the worker starts |
| `CONNECT_TIMEOUT_SECONDS` | `5` | TCP connect timeout, 1 to 60 |
| `HANDSHAKE_TIMEOUT_SECONDS` | `5` | TLS handshake timeout, 1 to 60 |
| `ALLOWED_PORTS` | `443,8443` | Ports a check may connect to |
| `ALLOWED_PRIVATE_NETWORKS` | unset | Private networks that checks may reach, e.g. `10.20.0.0/16` (see below) |
| `MAX_ENDPOINTS` | `1000` | Maximum number of endpoints, 1 to 100000 |
| `ALERT_ERROR_AFTER_FAILURES` | `3` | Failed checks in a row before an endpoint is shown in the `error` state. This state is not emailed |

By default a check refuses every address that is not public: private networks, loopback,
link-local (including cloud metadata at `169.254.169.254`), multicast and reserved ranges. To
monitor internal hosts, list their networks in `ALLOWED_PRIVATE_NETWORKS`. Only private
networks are accepted there, and the worker logs a WARNING with the list at startup. The
networks must not overlap the subnets of TLSight's own containers (below), otherwise the
worker does not start.

## Email alerts

Email alerts are optional and off by default. They are sent when all of these are set:

1. `SMTP_HOST` in `.env`.
2. The sender (`SMTP_FROM`) and the recipients (`ALERT_TO`), in `.env` or on the Settings page.
3. The password, if the server needs a login (`SMTP_USER`).
4. `EMAIL_ALERTS` switched on, in `.env` or on the Settings page.

The Settings page shows the resulting state next to the switch, for example "Email alerts are
off: SMTP_HOST is not set". The same state is on the About page and in `/metrics`
(`tlsight_email_alerts_enabled`). While email is off, alerts are not queued, so switching it on
later does not send what happened meanwhile. **Send test email** on the Settings page checks the
setup.

| Variable | Default | Meaning |
|---|---|---|
| `SMTP_HOST` | unset | SMTP server |
| `SMTP_PORT` | `587` | SMTP port |
| `SMTP_TLS` | `starttls` | `starttls` (usually port 587) or `ssl` (usually 465). Plain-text SMTP is not supported, and the server certificate is always verified |
| `SMTP_USER` | unset | Login. Without it, no login and no password are used |
| `SMTP_TIMEOUT_SECONDS` | `15` | SMTP timeout |

Gmail: `SMTP_HOST=smtp.gmail.com`, `SMTP_PORT=587`, `SMTP_TLS=starttls`, `SMTP_USER=` your
address, and an App Password (not the account password) as the SMTP password.

### SMTP password

The password is never an environment variable. It is stored once in the `smtp-secret` volume,
which only the worker mounts, read-only:

```bash
docker compose run --rm smtp-password     # asks twice, nothing is shown or logged
docker compose up -d worker               # the worker checks the password at startup
```

To read it from a file instead of the prompt, run
`docker compose run --rm -T smtp-password < password.txt` and delete the file afterwards. To
remove the stored password, run `docker compose run --rm smtp-password --remove`.

The tool container has no network and sees only this volume. The password file has mode `0400`
and belongs to the containers' user (UID 10001). If `SMTP_USER` is set but no password is
stored, email alerts stay off and the worker logs a WARNING `event=smtp_password_unusable`.

## Web access

| Variable | Default | Meaning |
|---|---|---|
| `APP_PORT` | `8080` | Host port of the UI, always bound to `127.0.0.1` |
| `TRUSTED_HOSTS` | `127.0.0.1,localhost,[::1]` | Host names the UI answers to. Keep `localhost`, the health checks use it |

## Container networks

TLSight uses three Compose networks with fixed subnets. Change them only if they clash with a
network on the host.

| Variable | Default | Network |
|---|---|---|
| `APP_SUBNET` | `192.168.250.0/24` | Internal network of edge and web, without internet access |
| `FRONTEND_SUBNET` | `192.168.251.0/24` | edge's network for the published port |
| `EGRESS_SUBNET` | `192.168.252.0/24` | worker's outbound network |

## Logging

| Variable | Default | Meaning |
|---|---|---|
| `LOG_LEVEL` | `INFO` | Also on the Settings page. Lines written while a container starts use the `.env` value |
| `LOG_MAX_BYTES` | `10485760` (10 MB) | Size of a log file before rotation, 64 KiB to 1 GiB |
| `LOG_BACKUP_COUNT` | `5` | Rotated files kept, 1 to 100 |

Where the logs are and how to read them: [operations.md](operations.md#logs).

## Advanced

These rarely need a change.

| Variable | Default | Meaning |
|---|---|---|
| `MAX_PENDING_REQUESTS` | `20` | Actions waiting for the worker. More are refused with `429` |
| `REQUEST_TTL_SECONDS` | `60` | Actions older than this are dropped |
| `RESULT_TTL_SECONDS` | `120` | Results nobody read are deleted after this |
| `COMPOSE_FILE` | unset | `docker-compose.yml:docker-compose.dev.yml` builds the images from a checkout ([development.md](development.md)) |

`DB_PATH`, `IPC_DIR`, `LOG_DIR`, `WORKER_LOG_DIR`, `SMTP_PASSWORD_FILE` and `DOCKER_SUBNETS`
are set by `docker-compose.yml` and must not be changed in `.env`.
