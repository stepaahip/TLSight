# TLSight

<img src="docs/assets/logo.svg" alt="TLSight" height="72">

[![CI](https://github.com/stepaahip/tlsight/actions/workflows/ci.yml/badge.svg)](https://github.com/stepaahip/tlsight/actions/workflows/ci.yml)
[![Quality Gate](https://sonarcloud.io/api/project_badges/measure?project=stepaahip_tlsight&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=stepaahip_tlsight)
[![Release](https://img.shields.io/github/v/release/stepaahip/tlsight)](https://github.com/stepaahip/tlsight/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**TLS certificate expiry and trust monitor.**

A small self-hosted service that watches the TLS certificates of a handful of endpoints
(designed for 10–15), shows their details and sends email alerts before
they expire. It also exports Prometheus metrics.

No monitoring system, but you still need to know what is going on with your TLS
certificates? Then TLSight is made for you.

![TLSight main page](docs/assets/screenshot.png)

> **No authentication yet.** The UI is published on `127.0.0.1` only. Do not expose it to a
> network until authentication is added (see the [roadmap](docs/roadmap.md)).

## Features

- Endpoints by host name, port and an optional connect IP (SNI is always the host name).
- Scheduled checks (every 12 hours by default) and on-demand checks.
- Certificate details: expiry, days left, subject, issuer, serial, SAN, SHA-256 fingerprint,
  key type and size, signature algorithm, trust and host name status.
- A page per endpoint with the presented and verified chain and the check history. Each
  certificate or the whole chain can be downloaded as PEM, DER, PEM bundle, PKCS#7 or ZIP.
- Custom CA per endpoint for hosts signed by a private CA.
- Search, sorting and bulk actions: check, enable, disable or delete the selected endpoints.
- CSV import and export of the endpoint list.
- Optional email alerts before expiry (30, 14, 7 and 1 days by default), on expiry and on
  recovery, without duplicates.
- Settings page for the theme, check interval, history retention, email alerts and log level.
- Logs page with the newest worker, web and access log entries, a level filter and search.
- Prometheus metrics at `/metrics`.

## Quick start

Requirements: Docker with Compose v2. The images (amd64, arm64) come from GitHub Container
Registry, so the source code is not needed. Download the two files of the
[latest release](https://github.com/stepaahip/tlsight/releases) and start:

```bash
mkdir tlsight && cd tlsight
curl -fsSLO https://github.com/stepaahip/tlsight/releases/latest/download/docker-compose.yml
curl -fsSL -o .env https://github.com/stepaahip/tlsight/releases/latest/download/env.example
chmod 600 .env
docker compose up -d
docker compose ps        # edge, web and worker become healthy
```

Open <http://127.0.0.1:8080> and add the first endpoint.

Email alerts are off by default. To send them, set the SMTP server in `.env`, store the
password with `docker compose run --rm smtp-password` and switch alerts on in **Settings**
([configuration](docs/configuration.md#email-alerts)).

## Architecture

```text
browser ──► 127.0.0.1:8080 ──► edge (HAProxy) ──► web (Flask, read-only DB, no internet)
                                                      │ request files (shared volume)
                                                      ▼
                                              worker (only DB writer, TLS checks, SMTP)
                                                      │
                                                      └──► internet: endpoints, SMTP server
```

- **web** shows the data and accepts actions, but it cannot write to the database or reach the
  internet. Every action becomes a request file that the worker validates.
- **worker** is the only component with database write access, outbound network and the SMTP
  password.
- **edge** is the only published port.

Details: [docs/architecture.md](docs/architecture.md).

## Documentation

| Document | Content |
|---|---|
| [docs/configuration.md](docs/configuration.md) | Settings, email alerts, SMTP password |
| [docs/operations.md](docs/operations.md) | Test email, logs, backup and restore |
| [docs/metrics.md](docs/metrics.md) | Prometheus series and example alert rules |
| [docs/architecture.md](docs/architecture.md) | Components, security model, data flow |
| [docs/development.md](docs/development.md) | Building from source, tests, dependencies |
| [docs/releasing.md](docs/releasing.md) | How releases are built and published |
| [docs/roadmap.md](docs/roadmap.md) | What is done and what is planned |
| [SECURITY.md](SECURITY.md) | Security model, known limitations, reporting |
| [CHANGELOG.md](CHANGELOG.md) | Changes per release |
