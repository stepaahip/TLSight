# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Release pipeline (`.github/workflows/release.yml`, `docs/releasing.md`): on a tag `vX.Y.Z`
  the CI runs again, the images are built for amd64 and arm64, scanned with Trivy before they
  are pushed, published to GitHub Container Registry with an SBOM, and a GitHub Release with
  `docker-compose.yml` and `env.example` is created. Images are signed with cosign once the
  repository is public.
- `docker-compose.dev.yml`: builds the images from a checkout with local names.
- `EMAIL_ALERTS=on|off`: pause alert emails without removing the SMTP settings. The state is on
  the About page and in `/metrics` (`tlsight_email_alerts_enabled`).
- The worker checks at startup that the SMTP password file is readable (WARNING
  `event=smtp_password_unusable`), not only at the first alert.
- SonarQube Cloud job in CI (runs once `SONAR_TOKEN` is set) and Trivy results to Code scanning
  (once the repository is public).
- Settings page (`/settings`, link in the header): theme (system, light, dark), check interval,
  history retention, email alerts on/off, sender, recipients and alert thresholds. A value set
  there overrides `.env` and applies at once, without a restart; each field shows where its
  value comes from and can be reset to `.env` when `.env` sets it. The SMTP connection is shown read-only, and
  "Send test email" is back as a button. `LOG_LEVEL` (web and worker together) is set there
  too and applies without a restart. Invalid values are shown under their field and next to
  Save.
- Dark theme for every page.
- Main page: a checkbox per row and "select all"; Check, Enable, Disable and Delete for the
  selected endpoints, and a "Check all" button. Checks run in the background; the table
  updates as results arrive and reports how many failed. The bar above the table always
  shows the endpoint and selected counts; its buttons appear with a selection.

### Changed

- "Send test email" works only while email alerts are on (the button is disabled, the API
  answers `denied`).
- Main page: the row button "Run" is now "Check", like the bulk action; the endpoint count
  moved from the header to the selection bar (the header keeps the last cycle time).
- Email alerts are off while `SMTP_USER` is set but no password is stored (was: on, failing at
  the first alert). The Settings page calls the on/off field "Email alerts switch", shows the
  resulting state next to it and the reason next to the test email button, says "Not
  configured" without `SMTP_HOST` and shows whether the password is set (never the password).
- No host preparation and no sudo: logs and the SMTP password are in named volumes, and
  `docker compose run --rm smtp-password` stores the password (asked twice, not echoed).
- Main page header: "Next cycle (UTC)" under "Last cycle (UTC)", or "Cycle running now";
  `/api/endpoints` returns `worker.next_cycle_at`.
- Main page without endpoints: the table says so ("No endpoints yet: add one above or import a
  CSV file") and the header shows "No checks yet" instead of the time of an empty cycle.
- Main page: the Subject column is gone (it repeated the host; still on the endpoint page and
  in the search); Issuer shows a short name such as "Let's Encrypt R11", the full DN in the
  tooltip.
- Email alerts are optional: without SMTP settings nothing else is needed, alerts are not
  queued (INFO `event=alert_skipped`, was: an ERROR and a `failed` alert each time), and
  switching emails on later does not send what happened meanwhile.
- `EMAIL_ALERTS` defaults to `off` (was `on`): alert emails are opt-in, so a fresh install
  never shows "on" without a mail setup.
- Upgrade notes:
  - if you send alert emails and `EMAIL_ALERTS` is not set in `.env` or on the Settings
    page, switch it on there (or set `EMAIL_ALERTS=on` in `.env`);
  - `docker-compose.yml` now pulls the released images; to keep building from a checkout put
    `COMPOSE_FILE=docker-compose.yml:docker-compose.dev.yml` into `.env`;
  - the SMTP password moves from the host file `secrets/smtp_password` (a Compose secret
    before) to the named volume `smtp-secret`: store it once with
    `docker compose run --rm -T smtp-password < secrets/smtp_password` (or type it:
    `docker compose run --rm smtp-password`), then `docker compose up -d` and delete
    `secrets/` (`sudo rm -rf secrets`). Only if you use an SMTP password.
  - database migration `005` (Settings page) runs at the first start, after an automatic
    backup.
  - log files are in the named volumes `logs-web` and `logs-worker` instead of `./logs/web`
    and `./logs/worker`: no `sudo install` step any more. Old files are not moved; the host
    directory `logs/` can be deleted (`sudo rm -rf logs`). Read logs with
    `docker compose logs` or `docker compose exec worker tail -f /logs/worker.log`.
- `SMTP_TLS=none` is no longer accepted: alerts and the SMTP password always travel over TLS
  (`starttls` or `ssl`), and a server that does not offer STARTTLS is refused.
- `SMTP_HOST` without `SMTP_FROM` or `ALERT_TO` no longer stops the worker: email alerts stay
  off with a WARNING until both are set (in `.env` or on the Settings page).
- Compose passes the variables of the Settings page only when they are set in `.env`; the
  built-in defaults are unchanged.
- Dependabot also updates the base images in `docker/` and `docker/edge/` (the old setting
  looked only at the repository root) and holds HAProxy at the 3.4 LTS branch.

### Fixed

- web logged `Control server error: Read-only file system` at every start (Gunicorn's control
  socket, now disabled).

## [0.4.0] - 2026-12-11

### Added

- About page (`/about`): what TLSight is for, what it does, links to the documentation on
  GitHub. Footer on every page: About, GitHub, version, copyright, MIT License.
- Copy-to-clipboard buttons: on the main page next to the address a check used (bold); on the
  endpoint page next to every IP address, the serial (hex and decimal) and every SHA-256.
- "Metrics ↗" link in the header.
- Metrics `ssl_cert_trusted`, `tlsight_alerts{status}` and
  `tlsight_build_info{component="worker"}`; `docs/metrics.md` with all series and example
  Prometheus alert rules.
- Backup and restore commands: `python -m tlsight.worker backup` and
  `restore FILE` (`docs/operations.md`). Manual backups are never rotated; a restore copies the
  current database first and is refused while the worker runs.
- End-to-end alert test with a local TLS server and a local SMTP server.

### Changed

- **Renamed to TLSight** ("TLS certificate expiry and trust monitor"), with a logo
  (`docs/assets/`: logo, icon, social preview) shown in the UI header and as the favicon.
  Breaking:
  - Python package `ssl_monitor` → `tlsight` (`python -m tlsight.worker ...`);
  - Compose project `ssl-monitor` → `tlsight`, images `tlsight-<component>`: the data volume
    changes, move the database as described in `docs/operations.md` (Upgrade from
    `ssl-monitor`);
  - metrics `ssl_monitor_*` → `tlsight_*` (`ssl_cert_*` unchanged);
  - email subjects `[SSL] ...` → `[TLSight] ...`;
  - header `X-Requested-By: ssl-monitor` → `X-Requested-By: tlsight`.
- A failed alert email is retried for 24 hours after it was queued (was: 5 attempts), then
  marked failed with an ERROR log line.
- The temporary "Send test email" button is removed; `POST /api/test-email` stays
  (`docs/operations.md`).
- Only one worker may use a database (lock file `/data/worker.lock`); a second one exits.
- Main page header: the endpoint count and the last cycle time are shown on one line under the
  title (`Endpoints: N · Last cycle (UTC): ...`).
- Endpoint page: the Chains card and its "Verified to a trusted root" section carry a short
  explanation as text instead of a hover hint.
- Main page: "checking…" / "deleting…" are shown under the Run and Delete buttons and
  "enabling…" / "disabling…" under the On/Off switch, in a line every row reserves, so the
  columns no longer move while an action runs.
- Breaking for metric consumers: the final series are documented in `docs/metrics.md`; the
  v0.1.x names (`ssl_cert_expiry_timestamp`, `ssl_cert_last_check_ok`, ...) are not exported.

### Fixed

- A custom CA uploaded as DER was refused about once in 50 files: trailing signature bytes
  that look like whitespace were stripped.

## [0.3.0] - 2026-12-11

### Added

- Trust status from a second, verifying handshake (system CA store, hostname check):
  ✓ / ✗ next to days left with the reason on hover (shown only, not emailed).
- Endpoint page (`/endpoints/<id>`, host in the table is a link): leaf details (serial,
  fingerprint, key, signature, SAN, AIA/OCSP), presented and verified chain, downloads of each
  certificate (PEM, DER) and of the chain (PEM bundle, PKCS#7, ZIP), check history (50 per
  page, any check can be opened).
- Migration `002`: raw certificates (deduplicated), chains, PKCS#7 per chain. The database is
  backed up before it is applied.
- `CHECK_RETENTION_DAYS` (365): older checks are deleted daily, the latest per endpoint is kept.
- Warning banner when the worker heartbeat is older than 3 minutes.
- Custom CA per endpoint (D47): upload a PEM (up to 5 certificates) or DER file on the
  endpoint page; the endpoint is then verified against that CA only and the table shows a
  green ⚙ instead of ✓. Migration `003` (`endpoint_cas`), worker actions `set_endpoint_ca` /
  `clear_endpoint_ca`, API `POST`/`DELETE /api/endpoints/<id>/ca`, download of each CA
  certificate. Only the add and upload routes accept bodies up to 32 KiB (web and edge).
- Custom CA in the Add form: stored with the new endpoint, so its first check already uses it.
- "Edit Connect IP" on the page of an endpoint added with a connect IP (change or remove; the
  endpoint keeps its id, history and alert state). API: `PATCH /api/endpoints/<id>`
  `{"connect_ip": ...}`, worker action `set_connect_ip`.
- "SSL Expiry Monitor" in the header links to the main page on every page; "Top" button on the
  endpoint page.
- CSV import and export of endpoints (`host;port;connect_ip`, `;` or `,`, optional header,
  `#` comments; at most 500 rows and 64 KiB; format help on an ⓘ icon). Imported rows are
  added without waiting for checks; the worker checks new endpoints in the background and the
  UI reports failed checks as they arrive, then a summary. Manual Add still checks at once.
  API: `POST /api/endpoints/import` (worker action `import_endpoints`, 20 rows per request),
  `GET /api/endpoints/export.csv`.
- `MAX_ENDPOINTS` (default 1000): add and import beyond it are denied.

### Changed

- Email only for certificate expiry (D45): no "Check failing" email any more; failures are
  shown in the UI (warning sign) and metrics. "Recovered" is sent only after an expiry email.
- Hosts must be fully qualified names (at least one dot): a single label such as `sedcdsc` is
  refused on add and import instead of being stored and failing DNS on every check.

### Fixed

- Hidden buttons ("Show more" in the history) were shown: button styles overrode `hidden`.

### Security

- Compose networks on fixed subnets (`APP_SUBNET`, `FRONTEND_SUBNET`, `EGRESS_SUBNET`); the
  worker refuses to start when `ALLOWED_PRIVATE_NETWORKS` overlaps them (`DOCKER_SUBNETS`).
- Secret masking also on worker result errors and on `last_error` in the API.
- Oversized request files are refused by web with a clear `400` instead of an internal error.

## [0.2.0] - 2026-12-11

### Security

- New layout (step 2g): edge (HAProxy) is the only published port (`127.0.0.1`); web has a
  read-only database, no secrets and no internet access (internal network); the worker is the
  only database writer and network user. All containers run as non-root with a read-only
  root filesystem, no capabilities and `no-new-privileges`.
- The SMTP password is a Docker secret file; it is no longer stored in the database, and
  `FERNET_KEY` is gone.
- Every check is limited by the target policy (allowed ports, no loopback or private
  addresses unless allowed), state-changing requests need the `X-Requested-By` header, strict
  Content Security Policy.
- Web UI is published on `127.0.0.1` only (was all interfaces, without authentication).
- SMTP settings, SMTP password and `FERNET_KEY` are no longer passed to the web container.
- `.gitignore` and `.dockerignore` added: `.env`, secrets, databases and logs are no longer
  committed or copied into images.

### Changed

- Default host port is `8080` (`APP_PORT`, was `8000`); the container port stays `8000`.
- Failed checks store and show a short reason ("DNS lookup failed: host not found",
  "Connection refused", "Connection timed out", "TLS handshake failed: ...") instead of the raw
  exception; the run endpoint answers `502` with host and port. The raw exception is logged.
- UI: app version above the endpoint count, "Endpoints: N", `Last checked (UTC)` shown as
  `YYYY-MM-DD HH:MM:SS`, error badge and reason in the table, "Back to top" button.
- `/health` includes the version.
- Adding an endpoint that already exists (same host, port and connect IP; host
  case-insensitive, trailing dot ignored) answers `409` with the existing id; the UI shows a
  message and highlights the existing row. Hosts are stored lower-case. Create answers `201`
  with the new id.
- UI: search (host, IP, subject, issuer, error), sorting by host, port, connect IP and days
  left (kept across reloads), table headers on one line, larger "Back to top" button (about 2x).
- UI: the message above the table closes by itself (successes after 5 s, errors after 15 s;
  the close button stays). Subject and issuer wrap after each comma, so long distinguished
  names no longer force horizontal scrolling.

### Fixed

- Database connections were never closed (`with sqlite3.connect()` only commits); now
  closed after each unit of work.
- Python 3.14, Flask 3.1, cryptography 51, Gunicorn 27 (hash-locked in `requirements/*.txt`).
- Legacy image: base pinned by digest, OS security updates, hash-checked install, pip removed,
  only `app/` copied into the image.
- Legacy code comments translated to English; code formatted with ruff.

### Added

- `ssl_monitor.common` (Phase 2 step 2a, not used by the running app yet): validated
  configuration, read-only and read-write SQLite connections, logging to a rotated file and
  stdout with secret masking, build info. `docs/configuration.md`.
- Schema migrations for the new worker (step 2b): runner with checksums and backups (last 5),
  `001_initial` with the target schema (unique endpoints, cascades, `DELETE` journal mode).
- Worker checker and target policy (step 2c, not used by the running app yet): one DNS
  lookup per check, every address validated, private networks only via
  `ALLOWED_PRIVATE_NETWORKS`, addresses tried in DNS order, readable error texts.
- Worker loop, alerts and mailer (step 2d, not used by the running app yet): alert state
  machine (thresholds 30/14/7/1, one `expired` email, error after 3 failed checks, recovery,
  reset on renewal), English plain-text emails, SMTP password from a secret file, bounded
  retries; scheduled cycle every 12 hours (`CHECK_INTERVAL_SECONDS`), heartbeat, graceful
  stop. Run with `python -m ssl_monitor.worker`.
- Request files between web and worker (step 2e, not used by the running app yet):
  add, enable/disable, delete, check, ad hoc check and test email requests with strict
  validation; a new endpoint is checked at once; requests are answered during a running
  cycle.
- New web (step 2f, not served yet; the switch is step 2g): read-only database, actions sent to
  the worker with progress per row, On/Off per endpoint (disabled rows greyed out), warning
  sign with the error on hover, resolved IP addresses with the one used in bold, temporary
  "Send test email" button, own stylesheet (no Bootstrap, no CDN), strict Content Security
  Policy, `/metrics` without `prometheus_client`. Each check stores all addresses DNS
  returned.
- Containers (step 2g): `docker/web.Dockerfile`, `docker/worker.Dockerfile`, `docker/edge/`
  (HAProxy 3.4), new `docker-compose.yml` with `data` and `ipc` volumes, log directories per
  component, read-only SQL shell (`--profile tools`). Web writes `access.log`.
- `scripts/dev.sh`: lint and tests in a throwaway Python 3.14 container.
- Tooling: `pyproject.toml` (ruff with bandit rules, pytest, coverage),
  `requirements/{web,worker,dev}.in` with hashed lock files.
- `ssl_monitor.worker.x509`: DER leaf parser (subject, issuer, serial, validity, SAN DNS/IP,
  SHA-256 fingerprint, key type/size/curve, signature) with unit tests on generated certificates.
- CI (`.github/workflows/ci.yml`): ruff, pytest with coverage summary, gitleaks, Trivy config
  and image scan (SARIF artifact). Dependabot for pip, Docker, Compose and Actions.
- `docs/development.md`, `SECURITY.md`.
- Documentation: README, `CLAUDE.md`, `docs/architecture.md`, `docs/roadmap.md`,
  `docs/legacy-notes.md` (actual v0.1.0 behaviour and schema), this changelog.
- `.env.example` lists all variables used by v0.1.x (without values).

### Removed

- Legacy v0.1.x application (`app/`), its root `Dockerfile` and tests; the scheduler container;
  `prometheus-client`; Fernet encryption and `FERNET_KEY`; `SCHED_INTERVAL_SECONDS`,
  `SMTP_STARTTLS`, `SMTP_PASSWORD` and `ENABLE_SCHEDULER` variables. The legacy database is
  not migrated: endpoints are added again (roadmap D8).
- APScheduler (never used), duplicate `prometheus_client` requirement, `requirements.txt`.
- Unused `ssl_cert_check_errors_total` metric (registered, never set).
- Old Ukrainian README; its verified facts moved to `docs/legacy-notes.md`.

## [0.1.0] - 2026-12-06

Legacy baseline before the restructuring: Flask web + scheduler container, SQLite, TLS expiry
checks, email alerts, Prometheus metrics. See `docs/legacy-notes.md`.

[Unreleased]: https://github.com/stepaahip/tlsight/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/stepaahip/tlsight/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/stepaahip/tlsight/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/stepaahip/tlsight/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/stepaahip/tlsight/releases/tag/v0.1.0
