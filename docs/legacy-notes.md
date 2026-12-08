# Legacy notes (v0.1.0)

What the code actually does before the restructuring. Written in Phase 0 from the code at tag
`v0.1.0` and the schema of the real database volume. It replaces the old README (Ukrainian,
partly aspirational). Where the old README and the code disagreed, the code is recorded here.

Use this file to plan migrations and to avoid losing behaviour. It is not updated after Phase 2;
the target design is [architecture.md](architecture.md).

## 1. Layout and runtime

| Item | Value |
|---|---|
| Code | `app/` package: `main.py` (Flask app, API, metrics), `scheduler.py`, `ssl_check.py`, `alerts.py`, `mailer.py`, `db.py`, `templates/index.html` |
| Image | One `Dockerfile` for both services, `python:3.11-slim`, runs as root, `COPY . .` (before Phase 0 this copied `.env` and `logs/` into the image) |
| Services | `ssl-monitor` (container `ssl-monitor-web`) and `ssl-monitor-scheduler`, same image |
| Web | Gunicorn `-w 1 --threads 8 -k gthread`, `--timeout 120 --graceful-timeout 30 --keep-alive 2`; Dockerfile `CMD` is overridden by Compose |
| Scheduler | `python -m app.scheduler`: plain `time.sleep` loop. **APScheduler is in `requirements.txt` but not used** |
| Port | `${APP_PORT:-8000}:8000` on all interfaces until Phase 0; now `127.0.0.1` only |
| Volumes | named volume `ssl_monitor_data` → `/data` (both services, read-write); `./logs` → `/logs` (both services) |
| Build | `build.network: host` |

Dependencies (`requirements.txt`, unpinned hashes): `Flask==3.0.3`, `APScheduler==3.10.4` (unused),
`prometheus-client==0.20.0` (listed twice, also as `prometheus_client`), `gunicorn>=23,<24`,
`cryptography==42.0.8`.

## 2. Environment variables

| Variable | Used by | Default | Notes |
|---|---|---|---|
| `APP_PORT` | Compose | `8000` | |
| `DB_PATH` | both | `/data/app.db` | |
| `TZ` | both | `Europe/Kyiv` (Compose) | |
| `LOG_DIR` | web | `/logs` | |
| `SCHED_INTERVAL_SECONDS` | scheduler | Compose `60`, code `3600` | target name `CHECK_INTERVAL_SECONDS` |
| `RUN_ON_STARTUP` | scheduler | `1` | |
| `ENABLE_SCHEDULER` | – | `1` (Compose) | **not read by any code** |
| `FERNET_KEY` | scheduler | none | crash loop if missing |
| `SMTP_HOST`, `SMTP_PORT` (587), `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM`, `ALERT_TO`, `SMTP_STARTTLS` (`1`) | scheduler | | copied into the `settings` table on every scheduler start; until Phase 0 also passed to web, which did not use them |

## 3. Database (real volume, read 2026-12-06)

The volume `ssl-expiry-monitor_ssl_monitor_data` was deleted on 2026-12-07 (owner decision,
roadmap D8 revised: stale test data, not migrated). The notes below are kept for reference.

- Journal mode **WAL** (file header bytes 18–19 = `2`); `app.db-wal` (≈160 KB) and
  `app.db-shm` exist and were not checkpointed. A copy of `app.db` alone is **not** a complete
  backup: use the SQLite backup API or `.backup`, or copy all three files with services stopped.
- Files owned by root inside the volume.
- Row counts from the main file only (WAL ignored, so possibly stale): 3 endpoints (all port
  443), 220 checks, 1 alert (`expiring_30`), 7 settings keys.

Schema:

```sql
CREATE TABLE endpoints (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  host TEXT NOT NULL,
  port INTEGER NOT NULL DEFAULT 443,
  connect_ip TEXT,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL
);
CREATE TABLE checks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  endpoint_id INTEGER NOT NULL,
  checked_at TEXT NOT NULL,
  days_left INTEGER, expiry_utc TEXT, issuer TEXT, subject TEXT,
  serial_number TEXT, san TEXT, error TEXT,
  FOREIGN KEY(endpoint_id) REFERENCES endpoints(id)          -- no ON DELETE CASCADE
);
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  endpoint_id INTEGER NOT NULL,
  kind TEXT NOT NULL,            -- expiring_<N> / expired / recovered
  sent_at TEXT NOT NULL,
  cert_expiry_utc TEXT, days_left INTEGER, message TEXT,
  FOREIGN KEY(endpoint_id) REFERENCES endpoints(id) ON DELETE CASCADE
);
CREATE INDEX idx_checks_endpoint_time ON checks(endpoint_id, checked_at);
CREATE INDEX idx_alerts_endpoint_time ON alerts(endpoint_id, sent_at);
CREATE INDEX idx_alerts_endpoint_kind_exp ON alerts(endpoint_id, kind, cert_expiry_utc);
```

- `checks` was created by an earlier `db.py` without `ON DELETE CASCADE`; `CREATE TABLE IF NOT
  EXISTS` never updated it. The code declares cascade but the real table does not have it.
- `PRAGMA foreign_keys=ON` is set per connection in the code; the endpoint delete route deletes
  `checks` explicitly, then the endpoint; `alerts` go by cascade.
- `settings` keys: `smtp_host`, `smtp_port`, `smtp_starttls`, `smtp_user`, `smtp_password_enc`
  (Fernet), `smtp_from`, `alert_to`.
- No `checks.details_json`. An uncommitted attempt to add it (it also deleted `settings`,
  `alerts` and the cascade from `db.py`, breaking the scheduler) was set aside in Phase 0;
  details come in Phase 5 through migrations.
- Timestamps: ISO 8601 UTC strings with microseconds (`datetime.isoformat()`).

## 4. HTTP routes (web)

| Method | Route | Behaviour |
|---|---|---|
| GET | `/` | UI |
| GET | `/health` | `{"status": "ok"}`, no DB check |
| GET | `/metrics` | see §6 |
| GET | `/api/endpoints` | all endpoints with the latest check (one query); `san` split on `,` |
| POST | `/api/endpoints` | JSON `host`, `port` (default 443), `connect_ip`; only "host not empty" and "port is int" are checked; returns `{"status": "created"}` without the id |
| DELETE | `/api/endpoints/<id>` | hard delete of checks + endpoint |
| POST | `/api/run/<id>` | TLS check inside the web process, stores the result; **no alert evaluation** |
| GET | `/api/check?host=&port=&connect_ip=` | ad hoc TLS check from the web process, not stored |

No enable/disable route. No input policy: any host, any port, any `connect_ip` (SSRF). No CSRF
or Host header checks. Errors return `str(e)` to the client.

## 5. TLS check (`ssl_check.py`)

- `socket.create_connection((connect_ip or host, port), timeout=5)`; DNS resolved by the socket
  call; SNI = host.
- Only a `CERT_NONE` handshake. No trust or hostname status.
- Because of `CERT_NONE`, `getpeercert()` returns `{}`, so the "dict" branch is dead code and the
  DER branch is always used.
- Stored: `days_left` (`timedelta.days`, floor), `expiry_utc`, `subject`, `issuer` (built from
  the private `oid._name`), serial (upper-case hex), DNS SAN joined with `,`.
- Leaf certificate only; no chain, no fingerprint, no key or signature information.

## 6. Metrics (`prometheus_client`, built per scrape from the DB)

Labels on every series: `endpoint_id`, `host`, `port`, `connect_ip` (`""` when unset). Only
enabled endpoints.

| Series | Unknown value |
|---|---|
| `ssl_cert_days_left` | `-1` |
| `ssl_cert_expiry_timestamp` | `0` |
| `ssl_cert_last_check_ok` | `0` (also when never checked) |
| `ssl_cert_last_check_timestamp` | `0` |
| `ssl_cert_check_errors_count` | – (cumulative count of failed checks) |
| `ssl_cert_check_errors_total` | registered but never set (HELP/TYPE only) |

`-1`/`0` for unknown conflict with the "unknown is absent" rule. Nothing consumes these metrics
(owner, 2026-12-06), so Phase 7 renames them without compatibility aliases.

## 7. Alerts (`alerts.py`, scheduler only)

Evaluated after each successful scheduled check; errors are ignored for alerting.

| Kind | Condition | Deduplication |
|---|---|---|
| `expiring_<N>` | `days_left` **equal** to one of `30, 20, 10, 5, 1` | one per `(endpoint, kind, cert_expiry_utc)` |
| `expired` | `days_left < 0` | reminder every 7 days |
| `recovered` | previous check failed or expired, current `days_left >= 0` | one per `(endpoint, kind, cert_expiry_utc)` |

Known defects: a threshold is missed if no successful check happens on exactly that day; the
email is sent inside the DB transaction before the `alerts` row is inserted (a failed insert
can lead to a duplicate, a failed send aborts the rest of the evaluation); `recovered` fires
after any transient error. Verified on the real host: one 30-day email received, no duplicate
after a Compose restart. Expired and recovery were never verified.

Owner decision 2026-12-06: target thresholds `30,14,7,1` with crossing semantics (D16).

## 8. Email (`mailer.py`)

SMTP with optional STARTTLS (no implicit TLS on 465), timeout 15 s, login only if user and
password are set. Settings are read from the `settings` table; the password is decrypted with
`FERNET_KEY`.

## 9. Logging

- web: `app.logger` → `/logs/app.log`, `RotatingFileHandler` 5 MB × 3, not to stdout.
- Gunicorn: `/logs/access.log`, `/logs/gunicorn-error.log`, no rotation.
- scheduler: `print()` to stdout only (Docker logs), no file.
- Files on the host owned by root; one shared `./logs` directory.

## 10. UI

Bootstrap 5.3.3 from jsDelivr CDN; inline `<script>` and `onclick` handlers; rows built with
`innerHTML` and a local `esc()` helper (escapes `& < >`, not quotes). Row number is a
presentation index. Add, Run and Delete only.

## 11. Old README claims that were not true

- "Python 3.11 + APScheduler scheduler": the scheduler is a sleep loop; APScheduler unused.
- "`details: dict` added to `CertCheckResult`": not in the code.
- "Hard delete removes all dependent records": true in practice (explicit delete + cascade on
  `alerts`), but the real `checks` table has no cascade.
- "Health checks": `/health` exists, no Docker health checks.
- "Fernet key needed by the scheduler": also passed to web, which did not need it.

## 12. Repository history

The three commits after `origin/main` (`add cryptography`, `add logs`, `add mailer; fix UI`)
contained `.env` (including SMTP password and `FERNET_KEY`) and `logs/`. They were never pushed
and were rewritten with `git filter-repo` in Phase 0; gitleaks is clean on the new history.
The SMTP password is rotated by the owner regardless.
