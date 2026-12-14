# TLSight

<p align="center"><img src="docs/assets/logo.svg" alt="TLSight" height="72"></p>

**TLS certificate expiry and trust monitor.** (Named "SSL Expiry Monitor" before v0.4.0.)

A small self-hosted service that watches the TLS certificates of a handful of endpoints
(designed for ~10–15), shows their details, and sends email alerts before they expire.
It also exports Prometheus metrics.

> **No authentication yet.** The UI is published on `127.0.0.1` only. Do not expose it to a
> network until the reverse proxy with authentication (roadmap, Phase 9) is in place.

## Features

- Endpoints by hostname, port and an optional connect IP (SNI is always the hostname).
- Scheduled checks (every 12 hours by default) and on-demand checks; ad hoc check of a host
  without saving it (API).
- Certificate details: expiry, days left, subject, issuer, serial, SAN, SHA-256 fingerprint,
  key type and size, signature algorithm, presented chain, trust and hostname status.
- A page per endpoint with certificate details, issuing CA, presented and verified chain and
  history; download each certificate or the whole chain (PEM, DER, PEM bundle, PKCS#7, ZIP).
- Custom CA per endpoint for hosts signed by a private CA: such an endpoint is verified
  against its own CA only and shows ⚙ instead of ✓.
- Search and sorting in the endpoint list; duplicates are refused.
- Bulk actions: select endpoints to check, enable, disable or delete them; "Check all".
- CSV import (checked in the background) and export of the endpoint list.
- Optional email alerts on thresholds (default 30/14/7/1 days), on expiry and on recovery,
  without duplicates; check errors are shown in the UI.
- Prometheus metrics at `/metrics`.
- Settings page: theme (light, dark, system), check interval, history retention, email
  alert settings and log level in the UI; `.env` gives the defaults.

Planned work (authentication and TLS on edge, backups, endpoint groups, ...) is in
[docs/roadmap.md](docs/roadmap.md).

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
docker compose config -q                  # check the configuration
docker compose up -d
docker compose ps                         # edge, web and worker should be healthy
```

Email alerts are optional and off by default: the SMTP server goes to `.env`; the sender,
the recipients and the on/off switch to `.env` or the Settings page; a password, if the
server needs one, is stored with `docker compose run --rm smtp-password`
([docs/configuration.md](docs/configuration.md#email-alerts-optional)). To build from a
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
| [docs/configuration.md](docs/configuration.md) | Environment variables, Settings page, SMTP password |
| [docs/releasing.md](docs/releasing.md) | Release pipeline and steps, going public |
| [docs/operations.md](docs/operations.md) | Test email, alert delivery, logs, backup and restore, upgrade from `ssl-monitor` |
| [docs/metrics.md](docs/metrics.md) | Prometheus series and example alert rules |
| [docs/development.md](docs/development.md) | Local setup, tests, dependency updates |
| [docs/legacy-notes.md](docs/legacy-notes.md) | What the v0.1.x code did (history) |
| [SECURITY.md](SECURITY.md) | Security model, known limitations, reporting |
| [CHANGELOG.md](CHANGELOG.md) | Changes (Keep a Changelog) |
