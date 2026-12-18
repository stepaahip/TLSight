# Operations

Everyday tasks on a running installation. Run the commands in the directory with
`docker-compose.yml`.

## Test email

**Settings → Send test email** sends an email to the recipients (`ALERT_TO`) with the current
settings. If it fails, the page shows the SMTP error. The button works only while email alerts
are on.

The same through the API:

```bash
curl -s -X POST -H 'X-Requested-By: tlsight' -H 'Content-Type: application/json' \
  -d '{}' http://127.0.0.1:8080/api/test-email
# {"request_id": "<id>"}, then after a few seconds:
curl -s http://127.0.0.1:8080/api/requests/<id>
```

The result has the status `ok` with the recipients, `error` with the SMTP reason, or `denied`
while email alerts are off.

## Alert delivery

An alert email that cannot be sent is retried every 5 minutes for 24 hours. After that it is
marked `failed` and the worker logs an ERROR `event=alert_send_failed`. An email that was sent
is never sent again.

Watch for failed deliveries with the `tlsight_alerts{status="failed"}` metric
([metrics.md](metrics.md)) or in the log:

```bash
docker compose exec worker grep 'event=alert_send_failed' /logs/worker.log
```

## Logs

web and worker write every line to the container output and to rotated files in their own
volume: `logs-web` holds `app.log` and `access.log`, `logs-worker` holds `worker.log`. The
files survive container updates, while `docker compose logs` shows only the current
container's output.

The **Logs** page (button on the main page) shows the newest 500 entries of `worker.log`,
`app.log` or `access.log`, newest first, with a minimum level, a search and a switch for the
health checks in the access log. The level filter only hides entries: what is written depends
on `LOG_LEVEL` (Settings page).

```bash
docker compose logs -f worker web                       # recent output
docker compose exec worker tail -f /logs/worker.log     # the file with its history
docker compose exec web tail -f /logs/app.log /logs/access.log
docker compose cp worker:/logs/worker.log .             # a copy on the host
```

The volumes are removed only with `docker compose down -v`, which also deletes the database.

The Compose project name is fixed (`tlsight`). Every directory with this `docker-compose.yml`
therefore uses the same volumes and the same database. A second, independent installation on
the same host needs its own project name, port and subnets, for example
`docker compose -p tlsight-test --env-file test.env up -d`.

## Backup

The database is in the `data` volume. The worker copies it safely while it runs:

```bash
docker compose exec worker python -m tlsight.worker backup
# backup written: /data/backups/app-20261211T120000Z-manual.db
docker compose cp worker:/data/backups/app-20261211T120000Z-manual.db ./backups/
```

Manual backups are never deleted by the worker. The worker also makes a backup before a
database upgrade and before a restore, and keeps the last 5 of those.

## Restore

A restore needs the worker to be stopped. The current database is backed up first, so a
restore can be undone the same way.

```bash
docker compose stop worker web
# only for a file from the host: copy it into the volume, readable for the containers
chmod 0644 ./backups/app-20261211T120000Z-manual.db
docker compose cp ./backups/app-20261211T120000Z-manual.db worker:/data/backups/
# restore
docker compose run --rm --no-deps worker \
  python -m tlsight.worker restore /data/backups/app-20261211T120000Z-manual.db
docker compose up -d
```

A backup from an older version is upgraded when the worker starts. A backup from a newer
version, a damaged file or a file that is not a TLSight database is refused, and nothing is
changed.

## Upgrade

Download the `docker-compose.yml` of the new release and read its release notes for new
settings, then:

```bash
docker compose pull
docker compose up -d
```

The worker backs up the database before it applies database changes.
