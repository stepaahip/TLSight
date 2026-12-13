# Operations

Everyday tasks on a running stack. Commands run in the project directory, as the user who
started Compose.

## Test email

**Settings → Send test email** checks the SMTP setup with the saved settings (roadmap D52);
the email goes to the recipients (`ALERT_TO`) only, and the page shows the SMTP error if it
fails. It works only while email alerts are on: otherwise the button is disabled and the
request is answered `denied` with the reason. The same through the API:

```bash
curl -s -X POST -H 'X-Requested-By: tlsight' -H 'Content-Type: application/json' \
  -d '{}' http://127.0.0.1:8080/api/test-email
# → {"request_id": "<id>"}; then, after a few seconds:
curl -s http://127.0.0.1:8080/api/requests/<id>
# → "status": "ok" with the recipients, "error" with the SMTP reason (no secrets),
#   or "denied" while email alerts are off
```

## Alert delivery

An alert email that cannot be sent stays `pending` and is retried at the end of every check
cycle and every 5 minutes for 24 hours after it was queued, then it is `failed` and the worker
logs an ERROR (`event=alert_send_failed ... final=True`, roadmap D49). A sent email is never
sent again; the one exception is a worker crash between the SMTP server accepting the email and
the database recording it, where the email is sent once more after the restart.

Watch for failed deliveries with the `tlsight_alerts{status="failed"}` metric
([metrics.md](metrics.md)) or in the log:

```bash
docker compose exec worker grep 'event=alert_send_failed' /logs/worker.log
```

## Logs

web and worker write each line to stdout and to rotated files in their own named volume
(`logs-web`: `app.log`, `access.log`; `logs-worker`: `worker.log`), so the files survive
recreates and upgrades, while `docker compose logs` keeps only the current container's output.

```bash
docker compose logs -f worker web                         # recent lines, all components
docker compose exec worker tail -f /logs/worker.log       # the file, with its history
docker compose exec web tail -f /logs/app.log /logs/access.log
docker compose cp worker:/logs/worker.log .               # a copy on the host
```

The volumes are removed only with `docker compose down -v` (which also deletes the database).

The Compose project name is fixed (`name: tlsight`), so every directory with this
`docker-compose.yml` uses the same volumes `tlsight_data`, `tlsight_logs-*`, ... and the same
database. A second, independent instance on the same host needs its own project name, port and
subnets, e.g. `docker compose -p tlsight-test --env-file test.env up -d`.

## Backup

The database lives in the `data` volume. The worker copies it with the SQLite backup API (safe
while it runs) to `/data/backups/`:

```bash
docker compose exec worker python -m tlsight.worker backup
# backup written: /data/backups/app-20261211T120000Z-manual.db
docker compose cp worker:/data/backups/app-20261211T120000Z-manual.db ./backups/
```

Manual copies (`-manual`) are never deleted by the worker. Automatic copies, written before
migrations (`-v002`, ...) and before a restore (`-pre-restore`), keep the last 5.

## Restore

The running worker holds a lock on `/data/worker.lock`, so a restore is refused until the worker
is stopped (and a second worker on the same database refuses to start). The current database is
copied to `/data/backups/app-...-pre-restore.db` first, so a restore can be undone the same way.

```bash
docker compose stop worker web
# only for a file from the host: put it into the volume, readable for UID 10001
chmod 0644 ./backups/app-20261211T120000Z-manual.db
docker compose cp ./backups/app-20261211T120000Z-manual.db worker:/data/backups/
# restore
docker compose run --rm --no-deps worker \
  python -m tlsight.worker restore /data/backups/app-20261211T120000Z-manual.db
docker compose up -d
```

A backup from an older version is migrated when the worker starts (with the usual
pre-migration copy); a backup from a newer version is refused. Files that are not an
tlsight database, or are damaged, are refused and nothing is changed.

## Upgrade from `ssl-monitor` (rename to TLSight, v0.4.0)

The Compose project was `ssl-monitor`, now it is `tlsight`. Docker names volumes after the
project, so the new stack starts with an empty `tlsight_data` volume. The old data stays in
`ssl-monitor_data` until it is moved with `restore`:

```bash
# 1. the old stack, named explicitly (works with either version checked out):
#    a manual backup, then stop and remove its containers and networks
docker compose -p ssl-monitor exec worker python -m ssl_monitor.worker backup
docker compose -p ssl-monitor down        # no -v: the old volumes stay

# 2. the new version, started with an empty database: released images (`docker compose up -d`)
#    or, from a checkout, built locally with docker-compose.dev.yml (docs/development.md)
git pull   # or: git checkout <the release tag>
GIT_COMMIT=$(git rev-parse --short HEAD) docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d --build

# 3. copy the old database into the new volume (the old volume is mounted read-only)
docker compose stop worker web
docker compose run --rm --no-deps -v ssl-monitor_data:/old:ro worker \
  python -m tlsight.worker restore /old/app.db
docker compose up -d
```

If step 2 fails with `Pool overlaps with other one`, the old stack is still running: run
step 1 as written (with `-p ssl-monitor`), then step 2 again.

Check the endpoints, history and custom CAs in the UI. Then remove what the old project left:

```bash
docker volume rm ssl-monitor_data ssl-monitor_ipc     # also drops its automatic backups
docker image rm ssl-monitor-edge:local ssl-monitor-web:local ssl-monitor-worker:local
```

Other changes to check: Prometheus rules and dashboards that use `ssl_monitor_*` series
(now `tlsight_*`, `docs/metrics.md`; `ssl_cert_*` are unchanged), email filters on the
`[SSL]` subject prefix (now `[TLSight]`), and scripts that send `X-Requested-By: ssl-monitor`
(now `tlsight`). Reload open UI tabs: the old page sends the old header and gets `403`.
