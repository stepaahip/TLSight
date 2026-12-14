# Roadmap

Status markers: `[ ]` planned, `[~]` in progress, `[x]` done **and verified** (tests or a check
on a real host). Each phase ends with: tests green, docs updated, CHANGELOG `[Unreleased]`
updated, this file updated, merged with `--no-ff` from `feature/<name>`.

Order rationale: the privilege split (Phase 2) comes before certificate details (Phase 5), because
after the split only the worker writes to the database; adding `details_json` earlier would mean
writing it in two places (manual check and scheduler) and rewriting both again.

## Owner decisions (recorded 2026-12-06)

| # | Decision | Reason |
|---|---|---|
| D1 | Privilege split: read-only `web` without internet, `worker` as the only DB writer with network and secrets, request files between them | SSRF, secret theft, silent-failure risks (architecture §2) |
| D2 | UI on `127.0.0.1` only; later reverse proxy + authentication | No auth yet |
| D3 | All code, docs, commits in English; conversation with the owner in Ukrainian | Owner preference |
| D4 | Python 3.14.x for images and CI (minor held by Dependabot rules) | Baseline; also gives `get_verified_chain()` / `get_unverified_chain()` |
| D5 | Full CI and release pipeline on GitHub (GHCR, multi-arch, SBOM, cosign) | Baseline |
| D6 | SonarQube **not used** (baseline rule dropped) | Private repository; SonarQube Cloud is paid for private projects. Revisit if the repo becomes public |
| D7 | Keep Flask, drop APScheduler, no `prometheus_client` | Fewer dependencies, no security gain from a rewrite (architecture §3, §11) |
| D8 (revised 2026-12-07) | No migration of the legacy database: the new worker starts with an empty DB created by `001_initial`; endpoints are re-added by hand. Schema changes after that only through versioned migrations | Legacy data was stale test data (3 endpoints); the legacy volume was deleted 2026-12-07 |
| D9 (was P1) | SMTP password from a Docker secret file, not in DB; remove Fernet/`FERNET_KEY` | Secret never stored in DB; removes the `FERNET_KEY` risk class |
| D10 (was P3) | `edge` HAProxy container in front of web; web only on the internal network | Web without internet; edge timeouts; future TLS + auth point |
| D11 (was P4, refined by D23) | Private target ranges (RFC 1918, ULA, CGNAT) denied by default; opt-in per network with startup WARNING | Secure default against SSRF |
| D12 (was P5) | Allowed ports default `443,8443` (`ALLOWED_PORTS`) | Limits port scanning through the checker |
| D13 (was P6) | Two separate Python images: `ssl-monitor-web`, `ssl-monitor-worker` | Each image has only its own dependencies |
| D14 (was P7) | Bootstrap vendored into `static/` (no CDN); strict CSP `default-src 'self'`, no inline scripts | No third-party requests; CSP without exceptions |
| D15 (was P2) | (Volumes changed by D54.) Logs to rotated files on a host bind mount (`./logs/web`, `./logs/worker`) **and** to stdout; rotation by the application (`RotatingFileHandler`, 10 MB × 5); edge logs to stdout only | Logs readable on the host without entering containers (architecture §11) |
| D16 | Alert thresholds `30,14,7,1` (was `30,20,10,5,1` in legacy code), crossing semantics: an alert fires when `days_left` is at or below a threshold not yet alerted for this certificate, not only on the exact day | A missed check on the threshold day must not lose the alert |
| D17 | Metrics are renamed freely in Phase 7, no compatibility aliases | Nothing consumes the legacy metrics yet |
| D18 | Endpoints start on ports `443,8443` only (D12 default kept) | All current endpoints use 443 |
| D19 | Unpushed commits containing `.env` and `logs/` rewritten before the first push; SMTP password rotated by the owner | Secret never reaches the remote |
| D20 (was P8, 2026-12-07) | Expired alert: **one** email on entering `expired`, no weekly reminder | The certificate stays visible as expired in the UI and metrics; reminders are noise |
| D21 (was P9, 2026-12-07) | Vulnerability reports through GitHub private vulnerability reporting. It is available for public repositories only, so while the repo is private, collaborators report to the owner directly on GitHub | Owner preference; no separate mailbox |
| D22 (2026-12-07) | GitHub Free plan: no rulesets/branch protection and no Code scanning on the private repo. Exception recorded in CLAUDE.md; SARIF kept as a workflow artifact, Trivy table in the job summary; merge only with green CI (discipline) | Plan limits |
| D23 (2026-12-08) | The owner will monitor hosts in `10.29.0.0/16` and `10.30.0.0/16` (both full `/16`, confirmed). Opt-in by CIDR list `ALLOWED_PRIVATE_NETWORKS` (not an all-or-nothing switch); project Compose networks pinned to subnets outside the allowed list | Internal certificates without opening every private range; Docker's default pools (`172.17.0.0/12`) overlap these ranges |
| D25 (2026-12-08) | Every endpoint has its own page (host in the table is a link): leaf details, issuing CA, presented and verified chain, trust status, history. Each certificate and the whole chain downloadable as PEM, DER (`.cer`), PEM bundle (`fullchain.pem`), PKCS#7 (`.p7b`) and a ZIP with all of them | Owner request; replaces the details panel planned for Phase 5 |
| D26 (2026-12-08) | Table: no duplicates (same host + port + connect IP; host case-insensitive, trailing dot ignored; another connect IP is allowed), search, sorting by host, port, connect IP, days left | Owner feedback; UNIQUE constraint in the new schema |
| D27 (2026-12-08) | `CHECK_INTERVAL_SECONDS` default `43200` (every 12 hours) | Expiry changes on a scale of days; manual Run covers urgent checks |
| D28 (2026-12-08) | Phase 2 steps 2a–2g merge into the integration branch `feature/phase2-split`; it merges to `main` once, after 2g and the owner's check on the real host | Steps 2a–2f change nothing visible; one real-host check at the switch |
| D30 (2026-12-08) | Backups before migrations in `<db dir>/backups/` (`/data/backups/`), last 5 kept | Owner decision |
| D31 (2026-12-08) | Each check stores the IP address actually connected to (`checks.connected_ip`) | IPs change with DNS; history shows which server answered |
| D32 (2026-12-08) | Days left are computed on read from `not_after_utc`, never stored | A stored value goes stale |
| D33 (2026-12-09) | If any address a host resolves to is denied, the whole check is refused (`target denied: <host> resolves to <ip>, which is <reason>`) | A forbidden address hidden among allowed ones is never reached |
| D34 (2026-12-09) | Allowed addresses are tried in DNS order; an unreachable address moves on to the next; the address that answered is stored (`connected_ip`) | Hosts with several A/AAAA records, IPv6 without connectivity |
| D35 (2026-12-09) | Until `v1.0.0` the whole schema lives in `001_initial.sql`, edited in place; after a schema change the dev DB is deleted (`docker compose down -v`; the worker refuses a changed migration). From `v1.0.0`: normal migrations `002+`, backup before each | No production data before v1.0; migrations protect alert state and history afterwards. Exception recorded in CLAUDE.md |
| D36 (2026-12-09, email part replaced by D45) | Error alert by email after `ALERT_ERROR_AFTER_FAILURES` (3) consecutive failed checks; in the UI a yellow warning triangle in the row when the last check failed, the reason on hover | Unreadable certificates must not go unnoticed |
| D37 (2026-12-09) | Alert emails in English | Owner preference |
| D38 (2026-12-09) | Enable/disable per endpoint: an On/Off button pair in each row, the current state shown as the active button; new endpoints are enabled; a disabled endpoint stays listed with the whole row greyed out, is not checked on schedule, sends no alerts, and its Run button is inactive | Owner request |
| D39 (2026-12-10) | Each check stores every address the host resolved to (`checks.resolved_ips_json`). UI Connect IP column: a manual `connect_ip` as plain text; otherwise the resolved addresses of the last check in small grey text, the one connected to in bold, the first 3 shown and `+N` with the full list on hover; `—` when DNS failed or the host is an IP | Owner request: see which servers answer behind a name |
| D40 (2026-12-10) | Own small stylesheet instead of Bootstrap (no vendored framework, no CDN) | Owner decision: no third-party UI code; CSP `default-src 'self'` |
| D41 (2026-12-10) | New web UI: native `title` tooltips (no JS library); temporary "Send test email" button in the header (removed later); ad hoc check stays API only (endpoint page in Phase 5); a row shows "working…" until the worker answers, 30 s timeout → "worker did not answer"; table auto-refresh every 60 s; delete asks for confirmation | Owner decisions for step 2f |
| D42 (2026-12-11) | No copy of the target policy in web; the worker is the only place that applies it | The worker answers in under a second; a second copy would drift |
| D43 (2026-12-11) | CSV import and export. Format `host;port;connect_ip` (port default 443, connect IP optional), `;` or `,`, optional header, `#` comments and empty lines skipped, at most 500 rows and 64 KiB; the rules are shown on an ⓘ icon. Imported rows are added without waiting for checks; the worker checks new endpoints in the background and the UI reports failed checks as they arrive. Manual Add still checks at once. Export: all endpoints in the same format | Owner request: a large list is added in seconds, not minutes |
| D44 (2026-12-11) | Compose networks on fixed subnets `192.168.250.0/24` (app), `192.168.251.0/24` (frontend), `192.168.252.0/24` (egress), outside the D23 ranges; changeable in `.env` (`APP_SUBNET`, `FRONTEND_SUBNET`, `EGRESS_SUBNET`); the worker refuses to start when `ALLOWED_PRIVATE_NETWORKS` overlaps them | D23: allowing internal networks must never reach the project's own containers |
| D45 (2026-12-11) | Email only for certificate expiry (thresholds, expired, and recovery after them). Check errors (D36's error email), trust status and everything else are shown in the UI only | Owner decision: mail is for expiry, the rest is in the frontend |
| D46 (2026-12-11) | Phase 5 schema changes go into migration `002` (the D35 in-place edit of `001` is no longer used: the real host has data, incl. alert state). Trust status: system CA store only, no extra CA option; a mark next to days left (✓ / ✗ with the reason on hover), details on the endpoint page. Check history kept `CHECK_RETENTION_DAYS` (365) days, older checks deleted daily; the endpoint page shows the last 50 with "more". Single-label hosts are refused | Owner answers for batch 2 |
| D47 (2026-12-11) | Custom CA per endpoint (replaces "no extra CA option" of D46): uploaded on the endpoint page (PEM with up to 5 certificates or one DER; each a CA or self-signed), parsed and stored by the worker (migration `003`, `endpoint_cas`); an endpoint with a custom CA is verified against it **only**, not the system store. The table shows a green ⚙ instead of ✓ for such endpoints. Not part of CSV import/export. PKCS#7 (`.p7b`) is the DER form of a whole chain; there is no other DER chain format | Owner request: internal hosts signed by a private CA |
| D48 (2026-12-11) | Follow-ups before `v0.3.0`: a custom CA can be chosen in the Add form and is stored with the new endpoint before its first check (a duplicate keeps its own CA; a bad file adds nothing); an endpoint added with a connect IP gets "Edit Connect IP" on its page (change or remove; same id, history and alert state); "SSL Expiry Monitor" links to the main page on every page; "Top" button on the endpoint page. Endpoint groups go to Phase 9 | Owner feedback on the custom CA build |
| D49 (2026-12-11) | Batch 3 (Phases 6, 7): alert delivery is retried at the end of every cycle and every 5 minutes for 24 h after the alert was queued, then `failed` with an ERROR (instead of 5 attempts). The "Send test email" button is removed (API `POST /api/test-email` stays, docs/operations.md); a "Metrics ↗" link takes its place. Alerts are verified end to end with a local TLS server and a local SMTP server (pytest), the owner's host checks the real email and `--force-recreate`. Manual backup and restore are worker commands (`backup`, `restore FILE`), documented and tested; automatic scheduled backups stay in Phase 9 | Owner answers for batch 3 |
| D50 (2026-12-11) | Name **TLSight**, tagline "TLS certificate expiry and trust monitor" (SSL is the obsolete protocol name; CertWatch, CertScope, CertLens, CertPulse, TLScope and similar names are taken). Logo B (shield + lens with an eye, the pupil is the green status dot). Package `tlsight`, Compose project and images `tlsight`, metrics `ssl_monitor_*` → `tlsight_*` while `ssl_cert_*` stay (domain term, as in blackbox exporter `probe_ssl_*`), email prefix `[TLSight]`. Data moves to the new volume with `restore` (`docs/operations.md`). Before `v1.0.0`, so the breaking changes go into one release | Owner decision; small follow-ups decided by the assistant |
| D51 (2026-12-11) | (Secret mount changed by D55.) Batch 4 (Phase 8) modelled on the public docker-status-page: `docker-compose.yml` + `docker-compose.dev.yml`, `release.yml` with per-platform builds, SonarQube Cloud job, Dependabot. The repository and its packages stay private until a release candidate, then become public; until then images are not signed (CLAUDE.md exceptions) and arm64 is built with QEMU (native arm64 runners once public). Email is optional: `EMAIL_ALERTS=on|off`, the `secrets/` directory is mounted instead of a Compose secret (which would require the file even without email), alerts are not queued while off. MVP criterion 1 stays "10–15 endpoints" | Owner decisions; mount instead of `COMPOSE_FILE` override chosen by the assistant (owner rejected the override) |
| D52 (2026-12-11) | Settings page before `v1.0.0`: theme (system/light/dark), check interval, history retention, email on/off, sender, recipients and alert thresholds are set in the UI; a UI value overrides `.env`, `.env` is the default, every field shows its source and can be reset; "Send test email" is back as a button on that page. SMTP host, port, TLS and user stay in `.env`, the password in the secret file. `SMTP_TLS=none` is removed (no plain-text SMTP). The worker validates UI values with the startup loader, stores them in `ui_settings` (not `settings`: that name marks a legacy database) and publishes the effective values for web; the theme is applied by the server for every page, not kept in the browser. `SMTP_HOST` without sender or recipients is no longer a startup error (email off with a WARNING), so they can be set on the page; Compose passes empty values for the page's keys, so the page can tell `.env` from the default | Owner answers (option a, `none` forbidden, override with reset, test email button, theme/retention/interval now); storage, theme delivery and the relaxed SMTP check chosen by the assistant |
| D53 (2026-12-13) | Main page: a checkbox per row and "select all" (shown rows) in the header; for the selection Check, Enable, Disable and Delete (with a confirmation listing the endpoints); a "Check all" button for every enabled endpoint. Checks are queued in the worker (in memory) and run in the background one per loop tick, so the UI does not wait for them; the table refreshes until each queued endpoint has a new result and then reports how many failed. Bulk requests carry at most 100 ids (4 KiB request files); the UI sends larger selections in chunks. The Subject column is removed (for a server certificate it repeats the host; it stays on the endpoint page and in the search); Issuer shows a short name (organization and common name, e.g. "Let's Encrypt R11") with the full DN in the tooltip. No "(required)" mark on Host and Port. Follow-up the same day: the selection bar is always shown with "Endpoints: N" and "Selected: M" on two lines at the buttons' height, the buttons appear with a selection, the header keeps only the last cycle time; the row button "Run" is renamed "Check"; "Send test email" works only while email alerts are on | Owner answers (bulk actions and Check all, Subject removed, short issuer, no required mark); in-memory queue, chunking and the short-name rule chosen by the assistant |
| D54 (2026-12-13) | Log files move from host bind mounts (`./logs/web`, `./logs/worker`, D15) to named volumes `logs-web` and `logs-worker`; files, rotation and one volume per component stay, the `sudo install -d ... logs` step is gone. Logs are read with `docker compose logs` or `docker compose exec <service> tail /logs/...` | A clean start in a new directory failed: Docker created the missing `logs/` as root and UID 10001 could not write. `.gitkeep` directories would not help (a clone belongs to the host user, and a release install has no repository). Owner decision |
| D55 (2026-12-13) | The SMTP password moves from the host directory `secrets/` (D51) to the named volume `smtp-secret`, read-only in the worker. It is stored by a one-off tool, `docker compose run --rm smtp-password` (worker image, no network, only that volume): asked twice without echo, or piped from a file, written with mode `0400`; `--remove` deletes it. No host directory is mounted into any container any more, so no sudo is needed | A clean start created `secrets/` as root. A ready-made password file in the repository was rejected: an edited tracked file is committed by `git commit -a`, it would need `644` or sudo to be readable by UID 10001, and a release install has no repository. Owner decision (option 1). Follow-up: with `SMTP_USER` and no password email alerts are off (`SMTP_password_not_set`), the field is "Email alerts switch" with the resulting state beside it, and the SMTP block says "Not configured" without `SMTP_HOST` (owner: the page showed "on" with no SMTP settings and no password). `EMAIL_ALERTS` defaults to `off` (owner: the switch showed "on" while email was off) |
| D29 (2026-12-08) | Basic target policy moves from Phase 4 into Phase 2 step 2c: ports `ALLOWED_PORTS` (443, 8443), loopback/link-local/multicast/reserved always denied, private ranges denied except `ALLOWED_PRIVATE_NETWORKS` (D23). DNS is resolved fresh on **every** check; the worker connects to the address it has just validated (no second lookup), so DNS changes are followed | Without it the worker would be an open SSRF proxy once it is the only component with network |
| D24 (2026-12-08) | UI: friendly check errors (DNS, refused, timeout, TLS) instead of raw exceptions; app version above the endpoint count; `Last checked (UTC)` as `YYYY-MM-DD HH:MM:SS`; "Back to top" button on long lists | Owner feedback on the running legacy UI; kept in the Phase 2 UI |

## Open proposals

None. New ones are added here before the phase that needs them.

---

## Phase 0 — Inventory and repository hygiene (security fixes only)

Goal: know exactly what the code does today; make the repo safe to work in. The only behaviour
changes are security fixes (port binding, secrets removed from web).

- [x] Read the current code and write [legacy-notes.md](legacy-notes.md): actual schema, routes,
      env variables, SMTP storage, metric names, alert rules, what of the old README is not true.
      Verified: code read at `v0.1.0`; schema read from the real volume
      (`alpine/sqlite`, `:ro`, `immutable=1`).
- [x] Uncommitted `db.py`/`main.py` edits (a `details_json` attempt that removed `settings`,
      `alerts` and the cascade, breaking the scheduler) set aside in `git stash`.
      Verified: `git status` clean for `app/`.
- [x] `.gitignore` / `.dockerignore`: `.env`, `secrets/`, `*.db*`, `logs/`, `.venv/`, ...
      Verified: `git status --ignored` lists `.env`, `logs/` as ignored; a test build listed
      the context without `.env`, `logs/`, `.git/`.
- [x] Remove `.env` and `logs/` from the three unpushed commits (`git filter-repo`, D19).
      Verified: `git log main -- .env logs` empty; gitleaks v8.30.1 over `main`: no leaks
      (the pre-rewrite history: 1 leak).
- [x] Rotate the SMTP password (Google App Password). Verified: owner revoked the old one and
      created a new one (2026-12-07). `FERNET_KEY` stays until Phase 2 removes it.
- [x] Remove the local images `ssl-expiry-monitor_ssl-monitor*` (built with `COPY . .`, they
      contain `.env`). Verified: `docker images` lists none (removed by the owner 2026-12-07).
- [ ] Delete the local branch `backup/pre-rewrite` and the stash once no longer needed (both
      still contain the old `.env`; never push them, never `git push --all`).
- [x] Publish the web port on `127.0.0.1` only (D2) and stop passing SMTP settings and secrets
      to web. Verified on the real host (2026-12-08): `ss -ltn` shows `127.0.0.1:8000` only;
      UI, add, run and scheduled checks work.
- [x] ~~Back up the current DB and `FERNET_KEY`~~ dropped by D8 (revised): the legacy volume
      `ssl-expiry-monitor_ssl_monitor_data` was deleted 2026-12-07 with the owner's approval.
      Verified: `docker volume ls` does not list it.
- [x] `SECURITY.md` (model, known limitations: no auth, localhost only; reporting per D21).
      Verified: reviewed against architecture §2 and legacy-notes.
- [x] `CHANGELOG.md`, this roadmap, `CLAUDE.md`, new README (current state and target).
      Root duplicates of `architecture.md`/`roadmap.md` and `README-OLD.md` removed; facts
      moved to `legacy-notes.md`.
- [x] Tag the legacy baseline `v0.1.0` (rewritten `main`, before this branch) for rollback.
      Verified: `git tag -n` (local tag, pushed together with `main`).

Done when: `legacy-notes.md` matches the code; gitleaks clean; localhost binding checked on
the real host. **All verified except the local cleanup item.**

## Phase 1 — Tooling and CI skeleton

- [x] `pyproject.toml` with ruff (incl. `S` bandit rules) and pytest config.
      Verified: `ruff check`, `ruff format --check`, `pytest` pass in `python:3.14-slim`.
- [x] `requirements/{web,worker,dev}.in` (direct deps only, each with a reason in a comment) →
      `pip-compile --generate-hashes` → `.txt`; install with `--require-hashes`.
      `prometheus-client` kept in `web.in` until Phase 2 (legacy `/metrics`, D7).
      Verified: hash-checked install in the dev container and in the image build.
- [x] Upgrade code to Python 3.14; Flask ≥ 3.1 (3.1.3); drop the unused APScheduler and the
      duplicate `prometheus_client` line; fix ruff findings (no suppressions needed); legacy
      comments translated to English; dead `getpeercert()` branch removed from `ssl_check.py`.
      Legacy `Dockerfile`: `python:3.14-slim` by digest, OS updates, hash-checked install,
      pip removed, only `app/` copied. Verified: image build + smoke test in a container
      (`/health`, `/api/endpoints`, add endpoint, `/metrics`); real-host run pending (Phase 0).
- [x] First unit tests: X.509 parsing (`src/ssl_monitor/worker/x509.py`) on certificates
      generated in fixtures (RSA, EC issued by a CA, Ed25519, expired, self-signed, no SAN,
      bad input) — no internet. Verified: 13 tests pass, coverage of the module 87 %.
- [x] `.github/workflows/ci.yml`: `permissions: contents: read`; ruff → pytest with coverage
      (job summary) → gitleaks → `trivy config` → Trivy image scan from `docker save` tarball
      (SARIF artifact + table in the summary); `concurrency` cancel; triggers: push on `main`,
      `pull_request`, weekly `schedule`, `workflow_call`. Actions pinned by SHA with version
      comments; Trivy and gitleaks images by digest; `.trivyignore` DS-0002 (root, legacy
      Dockerfile) until 2027-03-31. Verified locally: actionlint clean, every step's command
      run locally and green (image: 0 HIGH/CRITICAL). Verified on GitHub: CI run #2 on `main`
      (merge `f686e8c`, 2026-12-07) green (owner's Actions screenshot, 2026-12-09).
- [x] `.github/dependabot.yml`: weekly pip, docker, docker-compose, github-actions; minor+patch
      grouped; majors separate; Python held at 3.14. Verified on GitHub: update jobs for all
      four ecosystems succeed (2026-12-07 and 2026-12-08). Whether they open PRs is seen when
      an update is available.
- [x] gitleaks job in CI (full history). Verified locally and in CI run #2 on GitHub: no leaks.
- [x] GitHub plan: Free, private repo → no rulesets/branch protection, no Code scanning (D22);
      exception in CLAUDE.md; SARIF as an artifact, Trivy table in the job summary.
- [x] `docs/development.md`.

Done when: CI green on `main`; Dependabot opens PRs; failing lint/test/scan blocks merge
(by documented discipline, D22).

## Phase 2 — Privilege split: worker as the only writer

Steps (D28), each with tests, merged into `feature/phase2-split`:
2a `common` (config, DB connections, logging, version) · 2b migrations + `001_initial` ·
2c checker + basic target policy (D29) · 2d worker loop, alerts, mailer · 2e request-file
protocol · 2f new web · 2g Compose switch, remove `app/`, real-host check.

- [x] 2a: `src/ssl_monitor/common`: `config` (all variables validated at startup, every error
      reported at once, startup WARNINGs for less safe options), `db` (`connect_ro` with
      `mode=ro` + `query_only`, `connect_rw` with foreign keys, one transaction, always closed),
      `logs` (rotated file `0640` + stdout, same format, UTC, fail fast on a missing/read-only
      directory, secret masking filter), `masking`, `version` (build info, first log line);
      `docs/configuration.md`. Verified: 78 tests, coverage of `common` 94–100 %.
- [x] 2b: migration runner (`worker/migrate.py`) + `schema_migrations` (version, name,
      SHA-256, time); numbering without gaps; a changed applied migration, a DB newer than the
      code, a legacy or unknown DB are refused; each migration in one transaction with
      `foreign_key_check`; backup with the SQLite backup API to `<db dir>/backups/` before
      pending migrations on a non-empty DB, last 5 kept (D30).
- [x] `001_initial` (D8): `endpoints` (stable `AUTOINCREMENT` ids, lower-case host, port and
      empty-value checks, unique `(host, port, ifnull(connect_ip, ''))`, D26), `checks`
      (`ON DELETE CASCADE`, `connected_ip` D31, no stored days left D32, `ok`/`error`
      consistency), `alert_state`, `alerts_sent`, `worker_status`; journal mode `DELETE`.
- [x] Migration tests: empty DB → latest; re-run is a no-op; a second migration applies on
      top of data without loss and makes a backup; rollback on failure; refusals; WAL → DELETE;
      read-only directory readable with `mode=ro` (no `-wal`/`-shm`); schema constraints and
      cascades. Verified: 106 tests pass, `migrate.py` coverage 96 %.
- [x] 2c: `worker/targets.py` (D29, D33): host normalization (lower-case, IDN → punycode, RFC
      1123 labels, IP literals), `ALLOWED_PORTS`, one DNS lookup per check, every address
      checked (loopback, link-local, multicast, unspecified, reserved, IPv4 embedded in IPv6
      incl. NAT64 always denied; non-global denied unless in `ALLOWED_PRIVATE_NETWORKS`).
      `worker/checker.py` (D34): connects only to validated addresses in DNS order, separate
      connect/handshake timeouts, CERT_NONE read-only handshake with SNI (none for IP
      literals), leaf parsed by `x509.py`, short error texts, result with `connected_ip` and
      duration; policy and DNS failures are results, not exceptions. Verified: tests with a
      local TLS server (valid, expired, self-signed, SNI, refused, handshake timeout, non-TLS,
      next-address fallback) and a fake resolver; 168 tests pass, coverage 95–97 %.
- [x] 2d: `worker/alerts.py`: state machine per architecture §9 (D16 crossing thresholds,
      D20 one `expired` email, `error` after `ALERT_ERROR_AFTER_FAILURES`, recovery, reset on
      renewal), English plain-text emails (D37). `worker/mailer.py`: `starttls`/`ssl`/`none`,
      verified server certificate, password read from the secret file only when a user is set,
      safe error texts. `worker/store.py` + `worker/service.py`: check, state and queued alert
      in one transaction; sending after commit with up to 5 attempts; disabled endpoints never
      alert (D38); a manual check evaluates alerts. `worker/main.py` (no APScheduler):
      1-second tick, cycle on startup (`RUN_ON_STARTUP`) and every `CHECK_INTERVAL_SECONDS`
      (D27), alert retry every 5 min, heartbeat file + DB row every 30 s, SIGTERM/SIGINT stop
      between endpoints, exit codes 2 (config) / 1 (logs, migration). Verified: 213 tests pass
      (every alert transition, local SMTP server with STARTTLS/SSL/auth failures, worker on a
      temp DB with a fake checker, loop with a fake clock, `main()` failures), coverage
      `service`/`store` 100 %, `alerts` 99 %, `main` 88 %; smoke run of
      `python -m ssl_monitor.worker` in `python:3.14-slim`: migration applied, cycle finished,
      SIGTERM → exit 0, `worker.log` mode 0640.
- [x] 2e: request-file protocol (architecture §5). `common/ipc.py` (shared by web and worker,
      no network code): atomic writes (`O_EXCL`, fsync, rename, mode 0640), reads without
      following links and only regular files ≤ 4 KiB, strict shape validation (UUID4 id equal
      to the file name, action allow list, no unknown or duplicate keys, ints not bools, real
      bools, TTL and future skew 5 s), `submit` with the queue limit, `take_result` that never
      builds a path from an invalid id. `worker/requests.py`: oldest first, at most
      `MAX_PENDING_REQUESTS` per pass (extra → `rejected`), request deleted before it runs,
      target policy without DNS on add (`targets.validate_static`), results
      `ok/exists/not_found/denied/error/rejected` with safe texts, stale results and `.tmp`
      removed. Requests are also handled between endpoints of a cycle; an endpoint disabled or
      deleted meanwhile is skipped before connecting. A new endpoint is checked at once; the
      test email goes only to `ALERT_TO` (owner decisions, 2026-12-09). Verified: 298 tests
      pass (every rejection case, symlink/FIFO/oversized files, queue limit, each action on a
      temp DB), coverage `ipc` 98 %, `requests` 96 %; smoke run of the worker process with
      requests submitted from a second process (not_found, denied port and private
      `connect_ip`, SMTP not configured, bad file name dropped), SIGTERM → exit 0.
- [x] 2f: new web `src/ssl_monitor/web` (D40, D41): app factory, `wsgi:app` for Gunicorn,
      `queries.py` (read-only, latest check per endpoint, days left computed on read, D32),
      `metrics.py` (text exposition without `prometheus_client`, unknown values absent,
      disabled endpoints not exported). UI keeps D24 and D26 (friendly errors, version, UTC
      timestamp format, back-to-top, duplicate message with the existing row highlighted,
      search, sorting); adds D36 (yellow ⚠ with the reason on hover), D38 (On/Off pair, grey
      row, Run inactive), D39 (resolved addresses, the connected one bold, first 3 + `+N`),
      temporary "Send test email". Own stylesheet, scripts only from `/static`, DOM built with
      `textContent`. Security: `TRUSTED_HOSTS`, `X-Requested-By: ssl-monitor` on POST/PATCH/
      DELETE, JSON only, body ≤ 4 KiB, CSP `default-src 'none'` + `'self'` scripts/styles, no
      inline code, security headers, `no-store` on API. Verified: 331 tests pass (API, request
      files per action, header/host/body refusals, 429, 503, polling, metrics, import isolation
      by AST and in a fresh interpreter, end-to-end web → worker → web), coverage web 97–100 %;
      worker + Gunicorn (`workers=1`, gthread) in `python:3.14-slim` with seeded data: headless
      Chrome screenshot (all row states), no console errors or CSP violations, every action
      over HTTP (denied, exists, on/off, delete, not_found, SMTP not configured), 403 without
      the header, 400 for a foreign Host. The owner's browser check is part of 2g.

- [x] `add_endpoint` request: duplicate → result `exists` with the existing id (worker side,
      unique index authoritative). Verified: test with case and trailing-dot variants.
- [x] Web: DB opened with `mode=ro` (`common.db.connect_ro`); add/delete/enable/run/ad hoc
      check/test email become requests; `202` + polling; UI shows "working…" per row with a
      30 s timeout (D41). Verified: tests and the HTTP run above.

- [x] Integration test: web reads while worker writes (end-to-end test on one DB);
      read-only bind mount with `DELETE` journal mode: tested on a read-only directory (2b)
      and on the real `:ro` volume (2g, real host). A locked DB answers `503`, not a crash.

- [x] SMTP password from secret file (D9), SMTP settings from env, nothing in the DB; Fernet,
      `FERNET_KEY` and the legacy `app/` removed (2g). An empty password file with `SMTP_USER`
      set fails before connecting. Verified: mailer tests; stack run with the secret mounted.
- [x] `SCHED_INTERVAL_SECONDS` → `CHECK_INTERVAL_SECONDS`, `ENABLE_SCHEDULER` dropped (no
      compatibility). Verified: `.env.example`, `docs/configuration.md`, Compose.
- [x] Hard delete via cascade; test that no dependent rows remain (`checks`, `alert_state`,
      `alerts_sent`). Verified: `test_delete_cascades`.
- [x] `docs/configuration.md` (variables, Compose-only values, host preparation for UID 10001)
      and `.env.example` rewritten for the new layout (2g).
- [x] 2g: switch. Done: `docker/web.Dockerfile`, `docker/worker.Dockerfile`, `docker/edge/`
      (HAProxy 3.4 LTS), `docker-compose.yml` per architecture §4, web `access.log` written by
      the app, heartbeat kept during long cycles, legacy `app/`, root `Dockerfile`, legacy
      tests and `prometheus-client` removed, CI builds and scans the three images. Verified
      locally (2026-12-11, project `ssl-monitor-test`, port 18081, scratch log directories
      owned by 10001): all three containers healthy; web cannot reach the internet or the
      worker network, cannot write the DB or its root filesystem; all containers non-root,
      read-only, `cap_drop ALL`, `no-new-privileges`; only edge publishes, on 127.0.0.1; web
      image has no worker code; through edge: add (TEST-NET address, allowed only for the
      test), denied port, test email error, 405/403/400/413, CSP, `Server` removed; data kept
      after `--force-recreate`; log files 0640 owned by 10001 with the host group; sqlite tool
      read-only; headless Chrome through edge without console errors; Trivy config clean and
      0 fixable HIGH/CRITICAL in all three images; 318 tests pass. Real host (2026-12-11,
      owner + checks above): legacy stack, volume and logs removed; 11 hosts added; delete and
      re-add, duplicate message, On/Off, Run, Delete, search, sort, Connect IP display, ⚠ for
      an unresolvable host; test email received; error alert sent after 3 failures (D36);
      hosts kept across worker restarts. Follow-up: messages close by themselves, subject and
      issuer wrap after commas (headless Chrome check). Released as `v0.2.0`.

Done when: all legacy features work through the new path; web has no code path that writes the
DB; endpoints added on the real host survive `docker compose up -d --force-recreate`.

## Phase 3 — Containers and network isolation

Images, edge, Compose and logging were done in step 2g (owner decision 2026-12-11: edge
together with the switch, otherwise web would need a non-internal network).

- [x] `docker/web.Dockerfile`, `docker/worker.Dockerfile`: `python:3.14-slim` by tag + digest,
      OS updates, non-root UID 10001, hash-checked install, `pip uninstall pip`, only the
      component's own package, byte-code at build, health checks, OCI labels, `GIT_COMMIT`/
      `BUILD_DATE` build args last. Verified: build, Trivy config clean (2g).
- [x] `docker/edge/`: HAProxy 3.4 LTS (official Alpine, digest pinned), `apk upgrade
      --no-cache`, image user, timeouts, method allow list, body size limit (D10), rate limit,
      `Server` header removed; security headers are set by web. Verified: `haproxy -c`, stack
      run (2g).
- [x] Compose per architecture §4: networks `frontend`, `app` (internal), `egress`; volumes
      `data`, `ipc`; secret `smtp_password`; `read_only`, `tmpfs`, `cap_drop`,
      `no-new-privileges`, health checks, `depends_on: service_healthy`, log rotation, fixed
      project name; `tools` profile with the sqlite CLI. `docker-compose.dev.yml` with
      `build:` moves to Phase 8 (published images); until then the main file builds.
- [x] Logging per D15 / architecture §11: file + stdout, rotation settings from env, file
      handlers opened only in the single Gunicorn worker; `access.log` written by the app;
      Gunicorn `workers=1`, `gthread`, 8 threads, logs to stdout only. Verified: stack run (2g).
- [x] Verify on a real host: files appear in `./logs/web` and `./logs/worker` owned by 10001,
      rotation works (lower `LOG_MAX_BYTES` for the test), web cannot write to the worker's
      log directory, `docker compose logs` still shows the same lines. Verified 2026-12-11:
      files 0640 `10001:<host group>`; rotation in a throwaway project with
      `LOG_MAX_BYTES=65536` (`access.log.1` at 65 452 bytes); web has no `/logs/worker` and a
      read-only root; last 20 access lines identical in `docker compose logs` and the file.
- [x] Checks on a real host: web container cannot reach the internet
      (`docker compose exec web python -c "import socket; socket.create_connection(('1.1.1.1',443),3)"` fails);
      DB is read-only in web; worker has no published port; repeat the 50-refresh test.
      Verified 2026-12-11: `Network is unreachable`; write over `mode=rw` refused ("readonly
      database"); worker publishes no ports; 50 × (`/` + `/api/endpoints`) through edge, all
      `200`.

Done when: `trivy config` clean (or exceptions with reason + expiry); isolation checks pass.

## Phase 4 — Web and input security

Branch `feature/phase4-input` (batch 1, owner decision 2026-12-11: similar tasks in one batch,
one question round, one real-host check). Most items were built in Phase 2 (2c–2g).

- [x] `TRUSTED_HOSTS` (default `127.0.0.1,localhost,[::1]`, configurable) on every route.
      Verified: `test_untrusted_host_is_refused`; real host: foreign `Host` → `400` (2g).
- [x] `X-Requested-By` header required on POST/PATCH/DELETE; `403` otherwise. Verified:
      `test_state_change_needs_header`, import route included; real host through edge (2g).
- [~] Compose networks with fixed subnets outside `ALLOWED_PRIVATE_NETWORKS` (D23, D44); the
      worker refuses to start if they overlap (`DOCKER_SUBNETS`). Done: Compose `ipam`
      subnets `192.168.250–252.0/24` (D44), config check, tests (D23 ranges accepted with the
      defaults). Pending: real-host check.
- [x] Target policy in the worker (architecture §6), D11, D12 and D23 — built in Phase 2 step
      2c (D29). The web-side copy is dropped (D42). Verified: `test_targets.py` (denied ranges,
      mapped IPv6, DNS returning a private address, bad hostnames, ports).
- [x] A stored endpoint that violates the policy at check time is recorded as a failed check
      (`error="target denied: <reason>"`) and counts toward the error alert; never skipped
      silently. Verified: `test_checker.py` (denied connect IP, port, DNS answer) — the result
      is an ordinary failed check, so the alert path of `test_error_alert_after_three_failed_cycles`
      applies.
- [x] CSP and other headers; no inline scripts; own CSS instead of vendored Bootstrap (D40
      replaces D14's Bootstrap part). Verified: `test_index_has_csp_and_no_inline_code`,
      `test_no_external_resources`, headless Chrome without CSP errors (2f, 2g).
- [x] Parameterised SQL only (constant statements). Verified: ruff `S608` in CI, no formatted
      SQL in `src/`. Size caps: request and result files 4 KiB, bodies 4 KiB (edge and web),
      `MAX_ENDPOINTS` (default 1000) caps the endpoint list and so `/api/endpoints`, CSV import
      500 rows / 64 KiB. History pages get their `limit` in Phase 5. Verified: tests
      (`test_endpoint_limit`, `test_bad_requests`, `test_submit_refuses_request_over_4_kib`).
- [x] Secret masking helper + tests; no secrets in logs, results or API. `mask_secrets` was in
      the log filters; now also on worker result errors, import reasons and `last_error` in
      the API. Verified: `test_masking.py`, `test_last_error_is_masked`.
- [~] CSV import and export (D43): UI import (format help on the ⓘ icon), worker action
      `import_endpoints` without immediate checks, background checks of new endpoints, failed
      checks reported in the UI as they arrive; export of all endpoints. Done: tests (IPC
      validation, worker import, background check order, web routes, end-to-end), headless
      Chrome. Pending: real-host check.
- [~] `SECURITY.md` updated (import/export, masking, endpoint limit, subnets). Pending: review
      with the real-host check.

## Phase 5 — Certificate details (former P0)

Branch `feature/phase5-details` (batch 2, owner answers D45, D46).

- [x] Leaf details per architecture §7; field names final (`signature_hash` and
      `signature_algorithm_name` both stored, plus `trust` and `self_issued`). Verified:
      `test_details`.
- [x] Trust/hostname status with a second, verifying handshake to the same address;
      presented vs verified chain. Verified: `test_trust.py` (local root → intermediate → leaf:
      trusted, hostname mismatch, missing intermediate, expired, unknown root, verifying
      handshake failure).
- [x] `details_json` written by the worker for scheduled and manual checks; ad hoc checks
      return trust status and reason. Verified: `test_checks_store_trust_details_and_deduplicated_chains`.
- [x] Raw certificates stored by the worker (D25), migration `002` (D46): `certificates`
      (deduplicated by SHA-256), `chain_bundles` (PKCS#7 per distinct chain, built by the
      worker), `check_chains`, `check_certificates`. Web builds PEM, bundle and ZIP with the
      stdlib. Verified: storage tests, `test_upgrade_from_001_keeps_data_and_backs_up`.
- [x] Retention `CHECK_RETENTION_DAYS` (365, D46), daily, latest check per endpoint kept,
      unused certificates and chains removed. Verified: `test_retention_keeps_latest_and_removes_unused_certificates`.
- [x] API: `GET /api/endpoints/<id>[?check=]`, `GET /api/endpoints/<id>/checks?limit=&before=`;
      downloads per check: `/endpoints/<id>/checks/<check>/certs/<SHA-256>.{pem,cer}`,
      `/endpoints/<id>/checks/<check>/chain/{presented,verified}.{pem,p7b,zip}` with
      `Content-Disposition: attachment`, file names host + role + fingerprint prefix; a check
      of another endpoint is `404`. Verified: `test_web_details.py`.
- [x] UI: endpoint page `/endpoints/<id>` linked from the host: summary, leaf, both chains
      with per-certificate and whole-chain downloads, trust status, history (50 per page,
      "Show more", a click opens that check); ✓/✗ next to days left in the table. Verified:
      headless Chrome on seeded data (trusted, untrusted, hostname mismatch, failed, 60-check
      history with a renewal and an outage): all 16 download links `200`, no console errors.
- [x] Manual check against real hosts on the owner's host (migration `002` with a backup,
      trust of the 11 public hosts, page, downloads). Verified by the owner 2026-12-11.

Custom CA (D47), branch `feature/custom-ca`, then tag `v0.3.0`.

- [x] Worker: actions `set_endpoint_ca` (`data_b64`, the only request file allowed up to
      32 KiB) and `clear_endpoint_ca`; parsing (`parse_ca_upload`), migration `003`
      `endpoint_cas`, a manual check after each change; the verifying handshake uses only the
      custom CA when one is set; `trust.custom_ca` in `details_json`. Verified:
      `test_requests.py` (set, replace, clear, bad file, unknown endpoint, size limits),
      `test_trust.py` (private CA trusted only via the custom CA, self-signed server cert as
      its own CA, upload parsing), `test_migrate.py`.
- [x] Web: `POST`/`DELETE /api/endpoints/<id>/ca`, `GET /endpoints/<id>/ca/<SHA-256>.pem`
      (scoped to the endpoint); body limit 32 KiB on the upload route only (web and edge),
      4 KiB elsewhere. Verified: `test_web_details.py`; HAProxy with this config: 5000 bytes
      to `/api/endpoints` and 33000 to `/api/endpoints/3/ca` → `413`, 20000 to the CA route
      passes, 20000 to `/api/endpoints/3/cax` → `413`.
- [x] UI: "Custom CA" card on the endpoint page (upload / replace / remove, certificate list
      with PEM download); ⚙ in the table and "Trusted by the custom CA" on the page.
      Verified: headless Chrome against web + worker in a throwaway container: ⚙ / ✗ (custom
      CA) / ✓ marks, a leaf certificate refused with the reason, a root accepted and listed,
      PEM download `200`, remove restores the public-CA state; no console errors.
- [x] Add form: optional custom CA file sent with `add_endpoint` (`ca_b64`), stored in the
      same transaction as the endpoint, so the first check already uses it (D48).
      Verified: `test_add_with_custom_ca_checks_with_it_at_once`,
      `test_add_with_custom_ca_and_connect_ip_requests`; headless Chrome: a leaf file refused
      and nothing added, a root added and listed on the endpoint page, a duplicate keeps its
      CA; HAProxy: 20000 bytes to `POST /api/endpoints` pass, 33000 → `413`.
- [x] Endpoint page: "Edit Connect IP" for endpoints with a connect IP; worker action
      `set_connect_ip` (target policy, duplicate → `exists`, a check at once), API
      `PATCH /api/endpoints/<id>` `{connect_ip}` (empty or `null` removes it). Verified:
      `test_set_connect_ip`; headless Chrome: change (checked at once with the new address),
      loopback denied, duplicate reported, remove.
- [x] "SSL Expiry Monitor" header links to `/` on every page; "Top" button on the endpoint page.
      Verified: headless Chrome (link on both pages; Top shown after scrolling, returns to 0).
      Also fixed: `.btn` overrode the `hidden` attribute ("Show more" and "Remove CA" were
      visible when they should not be); now `[hidden]` always wins.
- [x] Check on the owner's host (migration `003` with a backup, upload through edge, an
      internal host signed by a private CA, add with a CA, edit connect IP). Verified by the
      owner 2026-12-11; released as `v0.3.0`.

## Phase 6 — Alerts and reliability

Branch `feature/phase6-reliability` (batch 3, D49).

- [x] State machine per architecture §9 with unit tests for every transition (incl. renewal
      by fingerprint change, error after N failures, restart in the middle). Verified:
      `test_alerts.py` (every transition and email text), `test_restart_continues_from_stored_state`.
- [x] End to end without the network: the real checker against a local TLS server, the real
      mailer against a local SMTP server, a controlled clock: 30-day alert, 14-day alert,
      expired while SMTP refuses, worker restart, expired sent once, renewal → recovery; every
      email exactly once. Verified: `tests/integration/test_alert_flow.py`.
- [x] SMTP timeout/refusal: logged, recorded in `alerts_sent`, retried for 24 h, then `failed`
      with an ERROR; never sent twice (the only exception, a crash between the SMTP accept and
      the commit, is documented). Verified: `test_failed_send_is_retried_for_24_hours_then_given_up`,
      `test_retry_succeeds_without_duplicate`.
- [x] DNS/TLS failures are check results (`test_checker.py`); a failing tick (e.g. `SQLITE_BUSY`
      after the 2 s busy timeout) is logged and retried (`test_run_survives_a_failing_tick_and_stops`);
      a check interrupted by a restart leaves no partial row (check, alert state and alert in
      one transaction).
- [x] One worker per database: a lock on `/data/worker.lock`, a second worker refuses to
      start (stderr only, it never opens `worker.log`). Verified:
      `test_second_worker_refuses_to_start_without_touching_the_log`; throwaway Compose stack.
- [x] "Send test email" action: API only (`docs/operations.md`), the UI button is removed (D49).
- [x] Owner's host: a real test email through the API; `docker compose up -d --force-recreate`
      sends nothing twice. Verified by the owner on 2026-12-11.

Backup and restore (MVP criterion 6, D49):

- [x] `python -m ssl_monitor.worker backup` (SQLite backup API, `/data/backups/*-manual.db`,
      never rotated) and `restore FILE` (refused while the worker runs; checks the file;
      copies the current database first; older schema migrated at start, newer refused);
      `docs/operations.md`. Verified: `test_backup_and_restore`,
      `test_manual_backups_are_not_rotated`, `test_restore_refuses_*`.
- [x] Backup → change → restore on a throwaway Compose stack (real images, UID 10001,
      read-only root): backup with `exec`, copy to the host and back with `docker compose cp`,
      restore refused while the worker runs, a second worker refused, restore with `run`,
      the change after the backup is gone, `pre-restore` copy written.
- [x] The same on the owner's host. Verified by the owner on 2026-12-11.

## Phase 7 — Observability

- [x] Final metric names and labels (D17: legacy names removed, listed as a breaking change in
      CHANGELOG); `ssl_cert_trusted`, `ssl_monitor_alerts{status}` and worker build info added;
      `docs/metrics.md` with example Prometheus alert rules. Verified: `test_metrics_endpoint`,
      `test_metrics_trust_worker_build_and_alerts`.
- [x] Business events (architecture §11): every one listed there is logged (`event=...`);
      version in UI, metrics (`ssl_monitor_build_info`) and the first log line. Verified: grep
      of `event=` in the sources against §11; `test_version.py`.
- [x] "Metrics ↗" link in the UI header (D49).
- [x] Worker heartbeat visible in UI: a red banner on both pages when the heartbeat is older
      than 3 minutes or missing (age computed by web, not the browser clock). Verified in
      headless Chrome (missing heartbeat); owner's host: worker stopped for 3+ min (2026-12-11).

## Name, logo and UI polish (D50)

- [x] Main page header: `Endpoints: N · Last cycle (UTC): ...` under the title. Verified in
      headless Chrome.
- [x] Main page header: "Next cycle (UTC): ..." on a second line under "Last cycle" (end of
      the last cycle, or the worker start if later, plus the current interval; "Cycle running
      now" during a cycle). `test_worker_status_has_the_next_cycle_time`; headless Chrome.
- [x] Endpoint page: short explanations under Chains and "Verified to a trusted root" (only
      these two, as asked). Verified in headless Chrome.
- [x] Copy buttons: main page next to the bold (used) address; endpoint page next to every
      IP, serial (hex, dec) and SHA-256. Verified in headless Chrome (clipboard content) and
      by the owner (2026-12-11).
- [x] "checking…" / "deleting…" under Run/Delete and "enabling…" / "disabling…" under On/Off,
      in a reserved line. Verified in headless Chrome: column positions and row heights equal
      before and during the actions.
- [x] Rename to TLSight with logo, favicon, social preview (`docs/assets/`), upgrade steps in
      `docs/operations.md`. Verified: tests; throwaway stacks (old version as a separate
      project with data → new version → `restore` from the old volume mounted read-only →
      endpoints back, `tlsight_*` metrics, logo and favicon served, old header refused).
- [x] About page and footer (About, GitHub, version, `© 2026 stepaahip`, MIT License, a
      motto). Verified: `test_about_page_and_footer`, `test_footer_copyright_years_grow`;
      headless Chrome.
- [x] Upgrade step 1 names the old project (`-p ssl-monitor`): on the owner's host the new
      branch was already checked out, so plain `docker compose exec/down` addressed the new
      project and the old stack kept the subnets (`Pool overlaps`). No data was touched.
- [x] Owner's host: the upgrade steps from `docs/operations.md` on the real data; logo, About,
      footer, copy buttons, action labels. Confirmed by the owner (2026-12-11).
- [ ] Owner: rename the GitHub repository to `tlsight`, set the social preview image
      (`docs/assets/social-preview.png`), update the local `origin` URL.

## Phase 8 — Release pipeline → v1.0.0 (MVP)

- [~] `release.yml` on tag `vX.Y.Z` (modelled on docker-status-page, D51): verify (SemVer, on
      `main`, code version, CHANGELOG section, Compose uses the version) → `ci.yml` via
      `workflow_call` → build per component and platform (amd64; arm64 native when public, QEMU
      while private), Trivy before push, push by digest with `--sbom=true` → join, tag, cosign
      (keyless, public repository only) → GitHub Release with notes, digests, assets
      `docker-compose.yml` + `env.example`. Written and checked with actionlint (+shellcheck);
      verified for real only by `v1.0.0-rc.1`.
- [~] Tags: exact version; final releases also `X.Y` and `latest`; `-rc.N` only exact.
- [x] Protected release tags: not available for a private repository on GitHub Free; documented
      in `docs/releasing.md` and CLAUDE.md exceptions; rulesets at "Going public".
- [x] `docs/releasing.md` (pipeline, steps, private packages, Going public).
- [x] Compose split: `docker-compose.yml` pulls `ghcr.io/stepaahip/tlsight/<component>:X.Y.Z`,
      `docker-compose.dev.yml` builds `tlsight-<component>:local`. Verified: `docker compose
      config -q` for both; throwaway stack with the dev file.
- [x] CI: SonarQube Cloud job (skipped without `SONAR_TOKEN`), coverage XML, Trivy SARIF to Code
      scanning when public, release-safe concurrency; Dependabot: Dockerfiles in `docker/` and
      `docker/edge/` (were not covered), HAProxy held at 3.4 LTS, own images skipped. Verified:
      actionlint.
- [x] Optional email (D51): `EMAIL_ALERTS=on|off`, no Compose secret (the `secrets/` directory
      is mounted, so no file is needed without email), alerts not queued while off (state still
      advances), state on About and in `/metrics`, password file checked at startup. Verified:
      `test_email_alerts_off_queue_nothing_but_keep_the_state`,
      `test_unusable_smtp_password_file_is_reported_at_startup`, `test_email_alerts_switch`,
      `test_email_alerts_state_on_about_and_metrics`; throwaway stack without `secrets/`.
- [x] web: Gunicorn control socket disabled (ERROR line at every start on the read-only root).
- [x] Owner's host: email on (About, test email, logs), then `EMAIL_ALERTS=off` (About shows
      off; the hint moved to its own line after the owner's feedback). Confirmed 2026-12-11.
- [x] Settings page (D52): `/settings` with theme, check interval (hours), history retention,
      email on/off, sender, recipients, thresholds; source per field, reset to `.env` (only
      where `.env` sets the variable, owner feedback 2026-12-12), read-only
      SMTP connection, "Send test email"; `set_settings` request validated by the worker with
      the startup loader, stored in `ui_settings` (migration `005`), applied at once (interval
      moves the current wait, lower retention deletes at once), published in
      `worker_status.settings_json`; dark and light theme on every page; "Settings" link in the
      header. Verified: `tests/unit/test_settings.py` (validation, reset, restart, invalid saved
      values, interval, retention), `test_settings_shape_rejected`, web tests (page, sources,
      theme on every page, end to end); throwaway stack and headless Chrome (save, reset, JS
      and worker validation messages, test email error, light/dark/system, main and endpoint
      pages in dark, no console errors).
- [x] `SMTP_TLS=none` removed (D52): a config error at startup; the mailer always uses TLS and
      refuses a server without STARTTLS. Verified: `test_server_without_starttls_is_refused`,
      config tests; SMTP tests now run over STARTTLS with a generated CA.
- [x] Settings page: `LOG_LEVEL` for web and worker (owner request 2026-12-12), applied
      without a restart (worker at once, web on its next request); errors under the field and
      next to Save, email addresses checked in the browser too (owner: an invalid sender
      seemed to be accepted, the error was only in the banner at the top). Verified:
      `test_log_level_applies_at_once`, `test_saved_log_level_applies_after_startup_lines`,
      `test_set_log_level_logs_the_change_either_way`, `test_web_applies_the_published_log_level`,
      `test_settings_page_has_logging_and_error_places`.
- [x] Main page bulk actions (D53): row checkboxes, select all, Check / Enable / Disable /
      Delete for the selection, Check all; checks queued in the worker and run in the
      background; Subject column removed, short Issuer. Verified: `test_check_endpoints_queues_and_runs_in_the_background`,
      `test_check_all_queues_enabled_endpoints`, `test_queued_check_skips_deleted_and_disabled`,
      `test_update_and_delete_endpoints`, `test_bulk_shape_*`, web route tests,
      `test_queued_checks_go_first_and_skip_the_sleep`, `tests/unit/test_dn.py`; headless Chrome against web with a fake-checker worker (select, select all
      with search, check and its summary, disable/enable, Check all, delete with confirmation,
      short issuers, light and dark, no console errors; Settings field errors); after the
      follow-up: the bar with and without a selection (same height),
      `test_index_counts_stay_in_the_selection_bar`,
      `test_test_email_button_is_disabled_while_email_alerts_are_off`,
      `test_test_email_is_refused_while_email_alerts_are_off`.
- [x] Owner's host: Settings page (save, reset, test email, theme, `.env` sources, log level,
      field errors) and the main page bulk actions (select, check, enable/disable, delete,
      Check all, short issuer, selection bar). Confirmed by the owner 2026-12-13.
- [x] Log volumes (D54): `logs-web` and `logs-worker` named volumes instead of `./logs/*` bind
      mounts. Verified: a throwaway stack from a new empty directory without any preparation
      started healthy; `/logs` files owned by `app` (10001) in both containers; the worker log
      kept the previous start after `--force-recreate`; volumes removed with `down -v`.
- [x] SMTP password in the `smtp-secret` volume (D55): `set-smtp-password` worker command and
      the `smtp-password` tool service. Verified: `tests/unit/test_secret.py`; a throwaway stack
      from an empty directory: no host directory created; WARNING `smtp_password_unusable`
      before, none after the password was piped in; file `app` `0400`; the worker cannot write
      the volume; terminal entry asked twice without echo, different entries refused;
      `--remove` works.
- [x] Owner's host: clean start with empty volumes (`down -v`) and the log volumes; email off
      by default, Settings page and main page header. Confirmed by the owner (2026-12-13).
- [x] Owner's host: SMTP password set with `docker compose run --rm smtp-password`, email
      switched on, test email received. Confirmed by the owner (2026-12-13).
- [x] Documentation refreshed for the release (README, SECURITY, architecture, configuration,
      operations, metrics); the owner rereads it before the tag.
- [ ] `v1.0.0-rc.1` (private): the pipeline end to end; pull on the owner's host.
- [ ] Before each release tag: the owner rereads the documentation and READMEs.
- [ ] Going public at a release candidate (`docs/releasing.md`), then a signed rc.
- [ ] MVP criteria (below) all verified → `v1.0.0`.

## Phase 9 — After MVP

- [ ] Network exposure: TLS + authentication on `edge` (HAProxy userlist with hashed passwords,
      or oauth2-proxy / SSO), `TRUSTED_HOSTS` for the real name; update SECURITY.md.
- [ ] Automated SQLite backup (backup API) with retention, documented restore.
- [ ] Optional: per-endpoint thresholds, STARTTLS, Slack/webhook notifications.
- [ ] Endpoint groups (owner request 2026-12-11, D48): endpoints split into groups instead of
      one long list. To decide before the work starts: one group per endpoint or tags, a group
      column in CSV import/export, per-group alert recipients, a group page vs a filter on
      the main page, group in metrics labels.
- [ ] Domain security checks (owner request 2026-12-11): for the domain of each endpoint,
      report missing or unexpected records and listings, shown on the endpoint page (not
      emailed at first). Candidates: CAA (missing, or the current issuer not allowed), DNSSEC
      status, presence in public blocklists (DNSBL / Safe Browsing style lists, with their
      terms of use), CT log entries for certificates the owner did not expect, HSTS (header,
      preload), and for mail domains SPF / DMARC / MTA-STS / TLSA (DANE). To decide before the
      work starts: which checks, how often (separate from the TLS interval), a DNS library
      (new worker dependency, needs approval) or DNS-over-HTTPS, which outbound requests the
      worker may make (each list is a third party that sees the domains), and whether results
      affect alerts or metrics.
- [ ] Alert email templates on the Settings page (owner request 2026-12-13): edit the subject
      and body of each alert kind (threshold, expired, check error, recovery) with
      placeholders (host, port, days left, expiry date, issuer, error, link to the endpoint
      page), a preview with sample data and a reset to the built-in text. To decide before the
      work starts: plain text only or also HTML, the placeholder syntax (a fixed list rendered
      by the worker with `str.format`-style substitution, no template engine and no code in
      templates), size limits, whether the test email uses the templates, and how alerts
      queued before a change are rendered (now: rendered when queued).
- [ ] Log viewer in the UI (owner request 2026-12-13): recent lines of the worker and web logs
      with a level filter and search, read-only. To decide before the work starts: the source
      (web mounting the `logs-worker` volume read-only and reading the files, vs the worker
      publishing recent events to the database; web never gets the Docker socket), how many
      lines, masking (log lines are already masked) and whether access logs are shown.

## MVP criteria

1. 10–15 endpoints checked reliably on the configured interval.
2. UI responsive during typical refreshes and manual checks.
3. Add, enable/disable, run, hard delete, history and certificate details work.
4. Threshold, expired and recovery alerts tested; no duplicates.
5. `/metrics` documented and stable; logs carry key events and rotate.
6. Data survives `--force-recreate`; backup/restore procedure tested.
7. Privilege split and isolation checks pass; UI on localhost only until auth exists.
8. Release pipeline produces signed multi-arch images.
