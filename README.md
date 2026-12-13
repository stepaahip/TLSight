# TLSight

<p align="center"><img src="docs/assets/logo.svg" alt="TLSight" height="72"></p>

**TLS certificate expiry and trust monitor.** (Named "SSL Expiry Monitor" before v0.4.0.)

A small self-hosted service that watches the TLS certificates of a handful of endpoints
(designed for ~10–15), shows their details, and sends email alerts before they expire.
It also exports Prometheus metrics.

> **Status:** being restructured to a privilege-separated design. See
> [docs/roadmap.md](docs/roadmap.md) for what is done and what is planned.
>
> **No authentication yet.** The UI is published on `127.0.0.1` only. Do not expose it to a
> network until the reverse proxy with authentication (roadmap, Phase 9) is in place.

## Current state (v0.4.x)

Three containers: **edge** (HAProxy, the only published port, `127.0.0.1:8080`), **web**
(Flask UI and API, read-only database, no internet, no secrets) and **worker** (scheduled and
on-demand checks every 12 hours by default, email alerts, the only database writer).
Implemented: add, on/off, run, delete, CSV import and export, ad hoc check (API), search and
sorting, duplicates refused, resolved addresses per check, email alerts on thresholds 30/14/7/1 days, on expiry
and on recovery (check errors are shown in the UI), `/metrics`. A page per endpoint shows the
certificate details, trust status, presented and verified chain (downloads in PEM, DER,
PKCS#7, ZIP) and the check history.

## Features (target, see the roadmap for status)

- Endpoints by hostname, port and an optional connect IP (SNI is always the hostname).
- Scheduled and on-demand checks; ad hoc check of a host without saving it.
- Certificate details: expiry, days left, subject, issuer, serial, SAN, SHA-256 fingerprint,
  key type and size, signature algorithm, presented chain, trust and hostname status.
- A page per endpoint with certificate details, issuing CA, presented and verified chain and
  history; download each certificate or the whole chain (PEM, DER, PEM bundle, PKCS#7, ZIP).
- Custom CA per endpoint for hosts signed by a private CA: such an endpoint is verified
  against its own CA only and shows ⚙ instead of ✓.
- Search and sorting in the endpoint list; duplicates are refused.
- Bulk actions: select endpoints to check, enable, disable or delete them; "Check all".
- CSV import (checked in the background) and export of the endpoint list.
- Email alerts on thresholds (default 30/14/7/1 days), on expiry and on recovery, without
  duplicates.
- Prometheus metrics at `/metrics`.
- Settings page: theme (light, dark, system), check interval, history retention, email
  alert settings and log level in the UI; `.env` gives the defaults.

Each item is marked done in the roadmap only after it is verified.

## Architecture in one picture

```text
browser ──► 127.0.0.1:8080 ──► edge (HAProxy) ──► web (Flask, read-only DB, no internet)
                                                      │ request files (shared volume)
                                                      ▼
                                              worker (only DB writer, TLS checks, SMTP)
                                                      │
                                                      └──► internet: endpoints, SMTP server
```

- **web** shows data and accepts actions, but it cannot write to the database or reach the
  internet. Actions (add, delete, run a check) become validated request files.
- **worker** is the only component with database write access, outbound network and secrets.
- **edge** is the only published port; it is the future place for TLS and authentication.

Details: [docs/architecture.md](docs/architecture.md).

## Quick start

Requirements: Docker with Compose v2. Released images (amd64, arm64) come from GitHub
Container Registry; the source code is not needed. Download `docker-compose.yml` and
`env.example` from the [latest release](https://github.com/stepaahip/tlsight/releases), then:

```bash
mv env.example .env && chmod 600 .env     # edit values; never commit .env
# once: log directories for UID 10001 (docs/configuration.md)
sudo install -d -o 10001 -g "$(id -g)" -m 2750 logs/web logs/worker
docker compose config -q                  # check the configuration
docker compose up -d
docker compose ps                         # edge, web and worker should be healthy
```

Email alerts are optional: the SMTP server goes to `.env`, the sender, recipients and the
on/off switch to `.env` or the Settings page (docs/configuration.md). To build from a
checkout instead: `docker-compose.dev.yml`, see [docs/development.md](docs/development.md).

Open <http://127.0.0.1:8080>.

```bash
curl -f http://127.0.0.1:8080/health
curl -s http://127.0.0.1:8080/metrics
docker compose --profile tools run --rm sqlite   # read-only SQL shell
```

## Documentation

| Document | Content |
|---|---|
| [docs/architecture.md](docs/architecture.md) | Components, privilege model, request-file protocol, data model, design history |
| [docs/roadmap.md](docs/roadmap.md) | Development plan and status |
| [docs/legacy-notes.md](docs/legacy-notes.md) | What the v0.1.x code actually does (input for migrations) |
| [docs/configuration.md](docs/configuration.md) | Environment variables and secrets |
| [docs/releasing.md](docs/releasing.md) | Release pipeline and steps, going public |
| [docs/operations.md](docs/operations.md) | Test email, alert delivery, backup and restore, upgrade from `ssl-monitor` |
| [docs/metrics.md](docs/metrics.md) | Prometheus series and example alert rules |
| [docs/development.md](docs/development.md) | Local setup, tests, dependency updates |
| `docs/releasing.md` | Release process and image verification (Phase 8) |
| [SECURITY.md](SECURITY.md) | Security model, known limitations, reporting |
| [CHANGELOG.md](CHANGELOG.md) | Changes (Keep a Changelog) |
