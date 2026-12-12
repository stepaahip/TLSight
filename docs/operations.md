# Operations

Everyday tasks on a running stack. Commands run in the project directory, as the user who
started Compose.

## Test email

The UI has no test email button (it was temporary, D41). Check the SMTP setup through the API;
the email goes to `ALERT_TO` only:

```bash
curl -s -X POST -H 'X-Requested-By: ssl-monitor' -H 'Content-Type: application/json' \
  -d '{}' http://127.0.0.1:8080/api/test-email
# → {"request_id": "<id>"}; then, after a few seconds:
curl -s http://127.0.0.1:8080/api/requests/<id>
# → "status": "ok" with the recipients, or "error" with the SMTP reason (no secrets)
```

## Alert delivery

An alert email that cannot be sent stays `pending` and is retried at the end of every check
cycle and every 5 minutes for 24 hours after it was queued, then it is `failed` and the worker
logs an ERROR (`event=alert_send_failed ... final=True`, roadmap D49). A sent email is never
sent again; the one exception is a worker crash between the SMTP server accepting the email and
the database recording it, where the email is sent once more after the restart.

Watch for failed deliveries with the `ssl_monitor_alerts{status="failed"}` metric
([metrics.md](metrics.md)) or in the log:

```bash
grep 'event=alert_send_failed' logs/worker/worker.log
```

## Backup

The database lives in the `data` volume. The worker copies it with the SQLite backup API (safe
while it runs) to `/data/backups/`:

```bash
docker compose exec worker python -m ssl_monitor.worker backup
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
  python -m ssl_monitor.worker restore /data/backups/app-20261211T120000Z-manual.db
docker compose up -d
```

A backup from an older version is migrated when the worker starts (with the usual
pre-migration copy); a backup from a newer version is refused. Files that are not an
ssl-expiry-monitor database, or are damaged, are refused and nothing is changed.
