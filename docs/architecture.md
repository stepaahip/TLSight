# Architecture

Target design. Parts not yet implemented are marked in [roadmap.md](roadmap.md); the code as it
was before the restructuring is described in [legacy-notes.md](legacy-notes.md). Where this
document and the code disagree, the code is the fact; fix the document or open a roadmap item.

## 1. Scope

- Small infrastructure: ~10–15 endpoints. 500 domains was only a hypothetical upper bound.
- Non-goals: microservices, an external database server, a frontend framework or build pipeline,
  Kubernetes, thousands of endpoints, STARTTLS protocols (SMTP 587, IMAP 143, etc.).

## 2. Threat model (why the split)

The service opens TCP/TLS connections to hosts supplied by a user and holds SMTP credentials.
Main risks:

| Risk | Example | Control |
|---|---|---|
| SSRF / internal scanning | `connect_ip=169.254.169.254`, `localhost:6379`, port sweeps | Target policy in the worker (§6); web has no network to reach anything |
| Secret theft | Exploit in the web process reads the SMTP password | Secrets only in the worker; web never sees them |
| Silent failure | Endpoint disabled, deleted or alert state corrupted → certificate expires unnoticed | Web cannot write the DB; actions are validated requests; deletes are logged |
| Pivot | RCE in Flask/Werkzeug used to reach the host network | Web is on an internal network only; non-root, read-only rootfs, no capabilities |
| Cross-site actions / DNS rebinding | A website makes the browser call `POST /api/...` | `Host` allow list, required custom header on state-changing requests |

## 3. Components

| Component | Image | Responsibilities | Network | Data access | Secrets |
|---|---|---|---|---|---|
| `edge` | `tlsight-edge` (HAProxy, official Alpine base) | Only published port (`127.0.0.1:8080` by default, `APP_PORT`); timeouts; security headers; later TLS and auth | `frontend` (bridge) + `app` (internal) | none | none (later: auth config) |
| `web` | `tlsight-web` (Flask + Gunicorn `gthread`) | UI, read API, `/metrics`, `/health`; writes request files | `app` (internal, no internet) | DB read-only; `ipc` rw | none |
| `worker` | `tlsight-worker` (plain Python process) | Scheduler loop, TLS checks, X.509 parsing, alerts, SMTP, DB migrations, request processing | `egress` (bridge, outbound only, no published ports) | DB read-write (only writer); `ipc` rw | SMTP password (Docker secret file) |

Two Python images instead of one: `web` does not need `cryptography` or network code, `worker`
does not need Flask or Gunicorn. Each image contains only its own dependencies.

### Why HAProxy in front of web

Docker does not publish ports for a container attached only to an `internal: true` network.
To keep `web` without internet access and still reachable from the host, `edge` sits on both
networks. It also gives client/server timeouts (protecting Gunicorn from slow or idle clients,
see design history) and is where TLS and authentication are added before network exposure.
Its config is validated at build time (`haproxy -c`).

### Why no APScheduler

The worker needs one loop: process request files every second, run scheduled checks every
`CHECK_INTERVAL_SECONDS`. A loop with `threading.Event.wait()` does this, handles SIGTERM
cleanly and removes a dependency.

### Why Flask (not FastAPI/Starlette)

Existing code is Flask; the web part becomes small (read-only views, request files). Flask ≥ 3.1
has `TRUSTED_HOSTS` for the Host allow list, Jinja2 auto-escapes, no async stack is needed.
Starlette + Uvicorn would mean a rewrite without a security gain for this size.

## 4. Compose layout

| Setting | edge | web | worker |
|---|---|---|---|
| user (image `USER`) | `haproxy` (UID 99, image user) | `10001:10001` | `10001:10001` |
| `read_only: true` + `tmpfs: /tmp` | yes | yes | yes |
| `cap_drop: [ALL]`, `no-new-privileges:true` | yes | yes | yes |
| `ports` | `127.0.0.1:${APP_PORT:-8080}:8080` | – | – |
| `networks` | `frontend`, `app` | `app` (internal) | `egress` |
| volumes | – | `data:/data:ro`, `ipc:/ipc`, `logs-web:/logs` | `data:/data`, `ipc:/ipc`, `logs-worker:/logs` |
| secret files | – | – | `smtp-secret:/run/secrets:ro` (optional `smtp_password`, written by the `smtp-password` tool) |
| healthcheck | `GET /edge-health` (HAProxy `monitor-uri`, edge itself) | `GET /health` (Python `http.client`, `Host: localhost`) | heartbeat file age in `/tmp` (< 120 s) |
| `depends_on` | web healthy | worker healthy (schema migrated) | – |

Networks have fixed subnets (D23): `app` `192.168.250.0/24`, `frontend` `192.168.251.0/24`,
`egress` `192.168.252.0/24`, changeable with `APP_SUBNET`, `FRONTEND_SUBNET`, `EGRESS_SUBNET`.
Compose passes the same values to the worker as `DOCKER_SUBNETS` (§6).

Common: fixed project `name: tlsight`, `restart: unless-stopped`, `stop_grace_period: 30s`,
logging `json-file` with `max-size: 10m`, `max-file: 3`. Base images pinned by tag + digest.
`docker-compose.yml` uses the released images `ghcr.io/stepaahip/tlsight/<component>:X.Y.Z`
(multi-arch, `docs/releasing.md`); `docker-compose.dev.yml` adds `build:` with local image names
`tlsight-<component>:local`, so a local build never replaces a released tag. `sqlite` tool service in `profiles: [tools]`: web image,
`python -m sqlite3`, DB mounted `:ro`, `network_mode: none`.

edge is attached to `frontend` only because Docker cannot publish a port from an internal
network; HAProxy itself makes no outbound connections. HAProxy (`docker/edge/haproxy.cfg`):
methods `GET HEAD POST PATCH DELETE` only (`405`), `Content-Length` > 4 KiB → `413` (32 KiB on
`POST /api/endpoints` and `/api/endpoints/<id>/ca` only, D47), 200
requests per 10 s per client (`429`), `X-Forwarded-For` replaced, `Server` header removed,
web re-resolved through Docker DNS after a recreate; logs to stdout only denied requests and
errors (`option dontlog-normal`), web logs every request in `access.log`.

`web` and `worker` share UID `10001` because they share the `ipc` volume. The only host
No host directory is mounted into any container: data, logs and the SMTP password are in
named volumes, created by Docker with the image's owner (§10, §11).

## 5. Request-file protocol (web → worker)

Directory layout on the `ipc` volume:

```text
/ipc/requests/   web writes, worker reads and deletes
/ipc/results/    worker writes, web reads and deletes
```

Writing is atomic: write `<id>.json.tmp`, `fsync`, rename to `<id>.json`. Readers ignore `*.tmp`.

Request:

```json
{"v": 1, "id": "<uuid4>", "action": "check_endpoint", "created_at": "2026-12-06T12:00:00Z",
 "params": {"endpoint_id": 3}}
```

| Action | Params | Result |
|---|---|---|
| `add_endpoint` | `host`, `port`, `connect_ip` (optional), `ca_b64` (optional custom CA, as in `set_endpoint_ca`) | new endpoint id; `rejected` if the CA file is not usable (nothing added); a duplicate keeps its own CA |
| `update_endpoint` | `endpoint_id`, `enabled` (bool) | ok |
| `set_connect_ip` | `endpoint_id`, `connect_ip` (optional; missing removes it) | `connect_ip`, `check_id`; target policy applies, `exists` if another endpoint has that host, port and IP; id, history and alert state are kept |
| `delete_endpoint` | `endpoint_id` | ok (hard delete, cascades) |
| `check_endpoint` | `endpoint_id` | check id |
| `adhoc_check` | `host`, `port`, `connect_ip` (optional) | check summary (not stored) |
| `import_endpoints` | `rows`: 1–20 objects `{host, port, connect_ip?}` | `added` (ids), `exists` (count), `failed` (`[{index, error}]`) |
| `set_endpoint_ca` | `endpoint_id`, `data_b64` (base64 of a PEM or DER file, ≤ 30000 chars) | `certificates` (count), `check_id`; `rejected` if the file is not a usable CA |
| `clear_endpoint_ca` | `endpoint_id` | `check_id` |
| `send_test_email` | none | ok / SMTP error text (no secrets); `denied` while email alerts are off |
| `set_settings` | `values`: object of Settings page keys (§10) → text (1–1024 printable characters) or `null` (remove the override) | `changed` (keys whose effective value changed); `rejected` with the validation errors, nothing saved |
| `check_endpoints` | `endpoint_ids`: 1–100 unique ids (D53) | `endpoint_ids` (queued or already waiting), `queued` (count), `skipped` (disabled or unknown ids); the checks run in the background |
| `check_all` | none | as `check_endpoints`, for every enabled endpoint |
| `update_endpoints` | `endpoint_ids` (1–100), `enabled` (bool) | `updated`, `not_found` (ids) |
| `delete_endpoints` | `endpoint_ids` (1–100) | `deleted`, `not_found` (ids); hard delete, cascades |

Worker validation (everything else is rejected and logged):

- file ≤ 4 KiB (≤ 32 KiB for `add_endpoint` and `set_endpoint_ca` only, D47), valid JSON
  object, no unknown keys;
- `v == 1`; `id` matches the UUID4 regex and equals the file name;
- `action` from the allow list; params checked per action: `endpoint_id` a positive `int`
  (not `bool`), `enabled` a real `bool`, `host`/`port`/`connect_ip` by the target policy (§6);
  `rows` a list of 1–20 objects with exactly the `add_endpoint` keys, each checked the same way;
  `values` (`set_settings`) a non-empty object with keys from the allow list only (never
  SMTP host, port, TLS, user, password file or paths), the values then parsed by the same
  loader as the environment;
- `created_at` not older than `REQUEST_TTL_SECONDS` (default 60) and not in the future;
- at most `MAX_PENDING_REQUESTS` (default 20) files processed; extra files are deleted and logged.

- files are opened without following links and must be regular files; the request file is
  deleted before the action runs (a request that crashes the worker is not retried);
- `host`, `port`, `connect_ip` of `add_endpoint`/`adhoc_check`/`import_endpoints` pass the
  policy without DNS
  (syntax, at least two labels, allowed port, IP literals); DNS is checked on every check (§6); a new endpoint
  beyond `MAX_ENDPOINTS` (default 1000) is `denied`;
- requests are taken oldest first, also between endpoints of a running cycle, so the UI does
  not wait for a long cycle; an endpoint disabled or deleted meanwhile is skipped.

Result:

```json
{"v": 1, "id": "<uuid4>", "action": "add_endpoint", "status": "ok",
 "finished_at": "2026-12-06T12:00:01Z", "data": {"endpoint_id": 4, "check_id": 17},
 "error": null}
```

`status`: `ok`; `exists` (duplicate endpoint, `data.endpoint_id` is the existing one, D26);
`not_found`; `denied` (target policy, `error` has the reason); `error` (SMTP failure or an
internal error, safe text); `rejected` (invalid request; written whenever the file name is a
valid id, so the UI does not wait for its timeout; `action` is then `null`). A new endpoint is
checked at once (`data.check_id`). Imported endpoints are not: the worker loop checks enabled
endpoints without any check one per pass (each tick and between endpoints of a cycle), without
sleeping while such endpoints remain, so request files are answered during a large import
(D43). Checks asked for with `check_endpoints` / `check_all` (D53) go to an in-memory queue in
the worker and run the same way, before the unchecked ones; an endpoint already waiting is not
queued twice, one disabled or deleted meanwhile is skipped, and a restart drops the queue. Import results list failed rows only, with reasons shortened to 100 characters. The test email goes only to `ALERT_TO`; the UI cannot name
a recipient. Result files are capped at 4 KiB too: long certificate fields are shortened and
an ad hoc check returns at most 10 SAN names plus their count.

Results are deleted by web after it serves them, and by the worker after `RESULT_TTL_SECONDS`
(default 120); `.tmp` files older than `REQUEST_TTL_SECONDS` are removed. Web limits pending
requests too and answers `429` when the queue is full. Both directories are created by the
worker with mode 0750 (web and worker run as the same UID 10001).

API (web, step 2f). Reads come from the database; every action writes a request file and
answers `202 {"request_id"}`; the UI polls `GET /api/requests/<id>` (`202 {"status":
"pending"}` until the result, then `200` with the result, served once), 30 s timeout (D41).

| Method and path | Action / response |
|---|---|
| `GET /api/endpoints` | endpoints with the latest check, alert state, worker status |
| `POST /api/endpoints` `{host, port?, connect_ip?, ca_b64?}` | `add_endpoint` (port 443 by default, empty `connect_ip` = none, `ca_b64` a custom CA file, D48) |
| `PATCH /api/endpoints/<id>` `{enabled}` or `{connect_ip}` | `update_endpoint`, or `set_connect_ip` (empty or `null` removes the connect IP) |
| `DELETE /api/endpoints/<id>` | `delete_endpoint` |
| `POST /api/endpoints/<id>/check` | `check_endpoint` |
| `POST /api/endpoints/import` `{rows: [{host, port?, connect_ip?}]}` | `import_endpoints`; the UI reads the CSV file and sends chunks of at most 20 rows (D43) |
| `POST /api/endpoints/check` `{endpoint_ids}` | `check_endpoints` (selected rows, D53); the UI sends chunks of at most 100 ids |
| `POST /api/endpoints/check-all` | `check_all` |
| `POST /api/endpoints/enabled` `{endpoint_ids, enabled}` | `update_endpoints` |
| `POST /api/endpoints/delete` `{endpoint_ids}` | `delete_endpoints` |
| `GET /api/endpoints/export.csv` | all endpoints as `host;port;connect_ip` with a header line, `Content-Disposition: attachment` |
| `POST /api/check` `{host, port?, connect_ip?}` | `adhoc_check` (API only, D41) |
| `POST /api/test-email` | `send_test_email` (the Settings page button, D52; docs/operations.md) |
| `GET /settings` | Settings page (D52): values from `worker_status.settings_json` |
| `POST /api/settings` `{values: {KEY: "value" \| null}}` | `set_settings` |
| `GET /api/requests/<id>` | result polling |
| `GET /endpoints/<id>` | endpoint page (Phase 5, D25): latest check, leaf details, both chains, history |
| `GET /api/endpoints/<id>[?check=<check id>]` | the endpoint and its latest check (or one of its checks) with `details` and both chains |
| `GET /api/endpoints/<id>/checks?limit=50&before=<check id>` | history, newest first, `limit` 1–200, `more` flag |
| `GET /endpoints/<id>/checks/<check id>/certs/<SHA-256>.{pem,cer}` | one certificate of that check (only if the check belongs to the endpoint) |
| `GET /endpoints/<id>/checks/<check id>/chain/{presented,verified}.{pem,p7b,zip}` | whole chain: PEM bundle, PKCS#7 (built by the worker), ZIP with every format |
| `POST /api/endpoints/<id>/ca` `{data_b64}` | `set_endpoint_ca` (D47); the UI reads the file and base64-encodes it |
| `DELETE /api/endpoints/<id>/ca` | `clear_endpoint_ca` |
| `GET /endpoints/<id>/ca/<SHA-256>.pem` | one custom CA certificate of that endpoint |
| `GET /metrics`, `GET /health` | metrics (§11); `200` or `503` when the DB is not readable |

State-changing requests need `X-Requested-By: tlsight` (`403` otherwise) and a JSON body
(`415`); bodies over 4 KiB (32 KiB for `POST /api/endpoints` and the custom CA upload) get `413`; a full queue `429`; a missing `ipc` directory `503`.

## 6. Target policy (SSRF control, worker side)

- `host`: ASCII only (IDN as punycode), lower-cased, RFC 1123 labels, ≤ 253 chars.
- `port`: integer in `ALLOWED_PORTS` (default `443,8443`).
- `connect_ip`: optional; must parse as IPv4/IPv6.
- On **every** check the worker resolves `host` afresh (if no `connect_ip`), checks **every**
  resulting address and connects to the checked address (no second resolution inside the same
  check → no DNS rebinding between check and use). Nothing is pinned between checks, so IP
  changes in DNS are followed.
- If **any** resolved address is denied, the whole check is refused (D33). Allowed addresses are
  tried in DNS order: an unreachable one (refused, timeout) moves on to the next; once TCP is
  connected, that address decides the result and is stored as `checks.connected_ip` (D34).
- Always denied: loopback, link-local (incl. `169.254.169.254`), multicast, unspecified,
  reserved, IPv4-mapped/compat forms of denied addresses.
- Private ranges (RFC 1918, ULA `fc00::/7`, CGNAT `100.64.0.0/10`) are denied by default.
  `ALLOWED_PRIVATE_NETWORKS` (comma-separated CIDRs, e.g. `10.29.0.0/16,10.20.0.0/16`)
  allows only those networks (internal certificates) and logs a WARNING at startup listing them.
  Loopback and link-local stay denied even if listed (startup error). Roadmap D23.
- The Compose networks of this project use fixed subnets (§4, `DOCKER_SUBNETS`); the worker
  refuses to start when `ALLOWED_PRIVATE_NETWORKS` overlaps them, so allowing internal networks
  never lets the checker reach the project's own containers. Note: Docker's default address
  pools are in `172.17.0.0/12`, which contains `10.29/16` and `10.30/16`.
- Timeouts: connect 5 s, handshake 5 s. Peer certificate size capped.
- The same policy applies to stored endpoints at check time, not only when they are added.
  A denied stored endpoint produces a failed check (`error="target denied: <reason>"`) that is
  visible in the UI and metrics and counts toward the `error` state; it is never skipped silently.

## 7. TLS check

1. TCP connect to the validated address; TLS handshake with `server_hostname=host` (SNI).
2. First handshake with `CERT_NONE` to read any certificate (expired, self-signed, wrong host).
3. Second handshake with the system trust store, `CERT_REQUIRED` and hostname check, to get
   `trust_status` (`trusted` / `untrusted` / `hostname_mismatch` / `error` with reason).
4. Python 3.13+ provides `SSLSocket.get_unverified_chain()` (chain as sent by the server) and
   `get_verified_chain()` (chain built to a trusted root). Both are stored; they are not the same
   thing and the UI labels them separately.
5. Leaf and chain parsed with `cryptography` (UTC-aware `not_valid_*_utc` properties).

The verifying handshake goes to the same address as the reading one. Results: `trusted`
(verified chain stored), `untrusted` (OpenSSL's reason, e.g. "unable to get local issuer
certificate", "certificate has expired"), `hostname_mismatch` (verify codes 62/64), `error`
(the verifying handshake itself failed; reason as for failed checks). Trust is shown in the UI
only, never emailed (D45). System CA store of the worker image (D46), unless the endpoint has a
custom CA (D47): then the verifying context is created with only those certificates
(`cadata`), the system store is not loaded, and `trust.custom_ca` is `true`. Uploads are
parsed in the worker only: a PEM file with 1–5 certificates or one DER certificate, each a CA
(`BasicConstraints ca=true`) or self-signed (so a server's own self-signed certificate can be
pinned); anything else is `rejected` with the reason. The custom CA is set per endpoint and is
not part of CSV import/export.

`details_json` (per check), final field names (Phase 5); `trust: {status, reason, custom_ca}` and
`self_issued` are added, chains are cut at 10 certificates:

```json
{
  "version": "v3",
  "serial_hex": "...", "serial_decimal": "...",
  "fingerprint_sha256": "...",
  "public_key": {"type": "RSA", "bits": 2048, "curve": null},
  "signature_hash": "sha256", "signature_algorithm_oid": "1.2.840.113549.1.1.11",
  "signature_algorithm_name": "sha256WithRSAEncryption",
  "not_before_utc": "...", "not_after_utc": "...",
  "san_dns": [], "san_ip": [],
  "aia_ca_issuers": [], "ocsp_urls": [],
  "presented_chain": [{"subject": "...", "issuer": "...", "not_after_utc": "...", "fingerprint_sha256": "..."}],
  "verified_chain": []
}
```

Unknown values are `null`, never `0` or `""`. An empty `presented_chain` only means the server
sent the leaf alone; it is not proof that intermediates are missing from anything else.

## 8. Data model (target)

SQLite, `PRAGMA foreign_keys=ON`, `busy_timeout` 2000 ms. Versioned migrations in
`worker/migrations/NNN_name.sql` (until `v1.0.0` only `001_initial`, edited in place, D35) (numbered without gaps), table
`schema_migrations(version, name, checksum, applied_at)`; an applied migration whose file changed
is refused. Before applying pending migrations to a non-empty DB the worker writes a backup with
the SQLite backup API to `/data/backups/` and keeps the last 5. Timestamps are UTC text
`YYYY-MM-DDTHH:MM:SSZ`.

| Table | Purpose |
|---|---|
| `endpoints` | `id` (stable PK, never renumbered), `host` (lower-case, no trailing dot), `port`, `connect_ip`, `enabled`, timestamps; unique `(host, port, connect_ip)` |
| `checks` | one row per check: trigger (`scheduled`/`manual`), `ok` + `error`, `connected_ip` (address actually used), `resolved_ips_json` (all DNS addresses, D39), duration, validity (`not_before_utc`, `not_after_utc`; days left are computed on read, never stored), identity fields, `trust_status`, `details_json`; FK → endpoints `ON DELETE CASCADE` |
| `certificates` | raw DER per distinct certificate, keyed by SHA-256 fingerprint (downloads, roadmap D25) |
| `check_certificates` | which certificates a check saw: chain kind (`presented`/`verified`), position; FK cascade from `checks` |
| `chain_bundles` | PKCS#7 per distinct chain, built by the worker (web has no `cryptography`) |
| `endpoint_cas` | custom CA per endpoint (D47, migration `003`): position 0–4, DER, fingerprint, subject, issuer, expiry; FK cascade |
| `alert_state` | per endpoint: current state, last threshold alerted, certificate fingerprint, consecutive failures; FK cascade |
| `alerts_sent` | log of sent/failed alerts; FK cascade |
| `worker_status` | heartbeat, version, last cycle time (shown in UI and metrics); `email_alerts` (004); `settings_json` (005): effective Settings page values with their source, written by the worker for web |
| `ui_settings` | values saved on the Settings page (migration `005`, D52): key, value, time; a row overrides the environment variable of the same name |
| `schema_migrations` | applied migrations |

The visible row number in the UI is a presentation index only.

The legacy database (legacy-notes §3) is not migrated (roadmap D8): `001_initial` creates the
target schema in an empty DB; a DB with legacy tables (`settings`, `alerts`) is refused.

Journal mode: rollback journal (`DELETE`), not WAL, because a WAL reader needs to create or write
the `-shm` file, which a `:ro` mount does not allow (verified by a test that reads from a
read-only directory).
Write volume is tiny, so WAL gives no benefit here.

## 9. Alerts (state machine)

States: `ok` → `expiring(threshold)` → `expired`; `error` after `ALERT_ERROR_AFTER_FAILURES`
(default 3) consecutive failed checks.

Email is optional: alerts are queued only while the worker sends alert emails
(`EMAIL_ALERTS=on` and SMTP set; reported in `worker_status.email_alerts`, migration 004).
Otherwise the state machine still advances and the event is logged as `alert_skipped`, so
switching emails on later never sends what happened while they were off.

- An alert is sent on entering a worse state or a lower threshold (30 → 14 → 7 → 1), once.
  Thresholds use crossing semantics: the lowest threshold `>= days_left` that was not yet alerted
  for this certificate fires, even if no check ran on the exact day. Several thresholds crossed
  at once produce one alert (the lowest).
- `expired` is sent once on entering the state, no reminders (roadmap D20).
- `recovery` is sent when the state returns to `ok`, or when the certificate fingerprint changes
  and the new certificate is `ok` (renewal). State resets then.
- `error` is a state, not an email (D45: only certificate expiry is emailed): it is entered
  when the failure count reaches the limit; the next successful check returns the state to
  `ok`/`expiring`. The UI marks a failing endpoint with a warning sign and the last error on
  hover (D36, step 2f). `recovery` is emailed only after an expiry email (expiring or
  expired) for the previous state, also when an error came in between.
- Alert state (`alert_state`: state, alerted threshold, `expired_alerted`, fingerprint, failure
  count) is updated in the same transaction as the check, and a new alert is queued there with
  its rendered subject and body (`alerts_sent`, status `pending`). Emails are sent after
  commit, at the end of every cycle and every 5 minutes. A failed send stays `pending` and is
  retried for 24 hours after the alert was queued, then `failed` with an ERROR (D49); with SMTP
  not configured it is `failed` at once. A `sent` alert is never sent again (a crash between
  the SMTP accept and the commit is the only case where an email goes out twice).
- Manual checks evaluate alerts too. Disabled endpoints are not scanned and never alert (D38);
  a manual check of a disabled endpoint stores the result only.
- Emails are plain text in English (D37). Thresholds from `ALERT_THRESHOLDS_DAYS` (default
  `30,14,7,1`).

## 10. Secrets and configuration

- SMTP password from a secret file (`SMTP_PASSWORD_FILE=/run/secrets/smtp_password`) in the
  named volume `smtp-secret`, mounted read-only into the worker only (D55). It is written by a
  one-off tool container (`docker compose run --rm smtp-password`: worker image, no network,
  only this volume, read-write) that asks for it without echo and stores it with mode `0400`.
  Optional: without email the volume stays empty (a Compose `secrets:` entry would require a
  file, and a host directory would be created by Docker as root). Read by the worker only, when
  sending; its readability is checked at startup (`smtp_password_unusable`). It is not stored in the database, so `FERNET_KEY` is no longer needed.
  The legacy `settings` table (Fernet-encrypted password) does not exist in the new schema.
- Other settings from environment variables, validated at startup (fail fast). SMTP host,
  port, TLS mode and user stay there. There is no plain-text SMTP: `SMTP_TLS` is `starttls`
  or `ssl`, and the server certificate is verified (D52).
- Settings page (D52): `THEME`, `CHECK_INTERVAL_SECONDS`, `CHECK_RETENTION_DAYS`,
  `EMAIL_ALERTS`, `SMTP_FROM`, `ALERT_TO`, `ALERT_THRESHOLDS_DAYS`, `LOG_LEVEL` may be
  overridden in the UI.
  Web only writes a `set_settings` request; the worker builds the configuration from its
  environment plus the saved values with the startup loader (same validation), stores them in
  `ui_settings`, applies them at once and publishes the effective values and their sources to
  `worker_status.settings_json`. Web never sees the worker's environment; the theme and the log
  level reach web the same way (web applies the published `LOG_LEVEL` on a request, at most
  every 5 s). Saved values that no longer fit the environment at startup are ignored
  with an ERROR (`settings_invalid`), and the page shows why.
- Logs, API responses and request/result files never contain secrets. Values whose names look
  secret (`password`, `token`, `key`, `secret`, `auth`) and credentials in URLs are masked.
- Less safe options are opt-in and logged as WARNING at startup (`ALLOWED_PRIVATE_NETWORKS`,
  any future `UNMASK_*`).

## 11. Logging and metrics

- **web** and **worker** log every line twice, in the same format:
  - to a file in `/logs` (a named volume per component, mounted only into it:
    `logs-web` → `app.log`, `access.log`; `logs-worker` → `worker.log`), rotated by the
    application with `RotatingFileHandler` (`LOG_MAX_BYTES` default 10 MB, `LOG_BACKUP_COUNT`
    default 5), file mode `0640`;
  - to stdout, rotated by Docker `json-file` (10 MB × 3), so `docker compose logs` works.
- Rotation inside the application is safe only with **one writing process per file**:
  - worker is a single process;
  - web runs Gunicorn with `workers=1` and `gthread` threads; file handlers are opened in the
    worker process (app factory), the Gunicorn master logs to stdout only.
  - Raising Gunicorn `workers` above 1 requires changing this design first (per-process files
    or external rotation).
- **edge** (HAProxy) logs to stdout only (Docker rotation); it logs denied requests and errors.
- The log volumes are named volumes (roadmap D54): Docker creates them from the image's
  `/logs` (owner `10001`, mode `0750`), so no host directory or sudo is needed and they survive
  recreates and upgrades. Host bind mounts were dropped: Docker creates a missing bind source
  as root, and the process then cannot write. If `/logs` is not writable anyway, the component
  logs an ERROR to stdout and exits (fail fast, no silent stdout-only mode).
- First log line: component, version, commit, build date.
- Business events (one line each, `event=...`): `check_result`, `email_alerts` (on/off and why,
  at start and after a change), `smtp_password_unusable`, `setting_from_ui` (at start),
  `checks_queued` (D53), `settings_changed` (key, old, new), `log_level_changed` (WARNING, worker and web), `settings_rejected`, `settings_invalid`, `alert_queued`, `alert_skipped`, `alert_sent`,
  `alert_send_failed` (WARNING, ERROR when given up), `endpoint_added` / `endpoint_updated` /
  `endpoint_deleted` / `endpoint_connect_ip_set` / `endpoint_ca_set` / `endpoint_ca_cleared` /
  `endpoints_imported`, `request_rejected` with the reason, `test_email_sent` /
  `test_email_failed` / `test_email_refused`, `start`, `worker_ready`, `stop`, `migration_applied`, `db_backup`,
  `retention`, `cycle_start` / `cycle_finish`, `tick_failed`, `worker_already_running`.
- `/metrics` is built by web from the database (text exposition, no extra dependency). Final
  series and example alert rules: [metrics.md](metrics.md).
- One worker per database: the worker holds an exclusive `flock` on `/data/worker.lock` for its
  lifetime (released by the kernel on exit or crash); a second worker and `restore` refuse to
  run while it is held (docs/operations.md).

## 12. Design history

Kept so that solved problems are not re-solved.

| Problem | Cause / observation | Resolution |
|---|---|---|
| Gunicorn `WORKER TIMEOUT`, hanging refresh | One `sync` worker blocked in `sock.recv` on idle/persistent connections; SQL took 0–2 ms | `gthread`, 8 threads: 50 refreshes without hangs. Now also edge timeouts |
| Scheduler restarted with Gunicorn worker | Scheduler lived inside the worker lifecycle | Separate scheduler process/container (now `worker`) |
| No scheduler INFO logs | Flask logger did not reach stdout | Explicit logging config |
| Interval 300 instead of 60 | Compose interpolation `${VAR:-60}` took a value from shell/`.env`; container not recreated | Check `docker compose config`; recreate after env changes |
| Web did not start: `/logs/gunicorn-error.log` not writable | Missing log directory | Now: host directories prepared with owner 10001; startup fails fast with a clear error if not writable |
| Scheduler crash loop `FERNET_KEY is not set` | Encryption without a key | Now: SMTP password as a secret file; Fernet removed |
| Gaps in row numbers after delete | UI showed DB primary key | Presentation index, IDs unchanged |
| `cryptography` deprecation warning | Naive datetime properties | `not_valid_after_utc` / `not_valid_before_utc` |
| `404 /.well-known/appspecific/com.chrome.devtools.json` | Chrome DevTools probe | Not an error |
