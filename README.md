# SSL Expiry Monitor

A small self-hosted service that watches the TLS certificates of a handful of endpoints
(designed for ~10–15), shows their details, and sends email alerts before they expire.
It also exports Prometheus metrics.

> **Status:** being restructured to a privilege-separated design. See
> [docs/roadmap.md](docs/roadmap.md) for what is done and what is planned.
>
> **No authentication yet.** The UI is published on `127.0.0.1` only. Do not expose it to a
> network until the reverse proxy with authentication (roadmap, Phase 9) is in place.

## Current state (v0.1.x, legacy)

What runs today: one image, two containers (`ssl-monitor-web`: Flask + Gunicorn;
`ssl-monitor-scheduler`: check loop and email), SQLite on a Docker volume, UI on
`127.0.0.1:8080`. Implemented: add, run, hard delete, ad hoc check, scheduled checks, email at
the 30-day threshold, `/metrics`. Not yet: enable/disable in the UI, certificate details,
history view, trust status, input policy. Exact behaviour: [docs/legacy-notes.md](docs/legacy-notes.md).

```bash
cp .env.example .env && chmod 600 .env   # fill in SMTP settings and FERNET_KEY
docker compose config                    # check interpolation (shell values win over .env)
docker compose up -d --build
curl -f http://127.0.0.1:8080/health
```

## Features (target, see the roadmap for status)

- Endpoints by hostname, port and an optional connect IP (SNI is always the hostname).
- Scheduled and on-demand checks; ad hoc check of a host without saving it.
- Certificate details: expiry, days left, subject, issuer, serial, SAN, SHA-256 fingerprint,
  key type and size, signature algorithm, presented chain, trust and hostname status.
- A page per endpoint with certificate details, issuing CA, presented and verified chain and
  history; download each certificate or the whole chain (PEM, DER, PEM bundle, PKCS#7, ZIP).
- Search and sorting in the endpoint list; duplicates are refused.
- Email alerts on thresholds (default 30/14/7/1 days), on expiry and on recovery, without
  duplicates.
- Prometheus metrics at `/metrics`.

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

## Quick start (target layout, from Phase 3)

Requirements: Docker with Compose v2.

```bash
cp .env.example .env                      # edit values; never commit .env
sudo install -d -o 10001 -g "$(id -g)" -m 2750 logs/web logs/worker   # log files, rotated by the app
mkdir -p secrets && printf '%s' 'smtp-password' > secrets/smtp_password && chmod 600 secrets/smtp_password
docker compose config                    # check the final configuration
docker compose up -d
docker compose ps                        # all services should be healthy
```

Open <http://127.0.0.1:8080>.

```bash
curl -f http://127.0.0.1:8080/health
curl -s http://127.0.0.1:8080/metrics
```

Local build from source: `docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d --build`.

## Documentation

| Document | Content |
|---|---|
| [docs/architecture.md](docs/architecture.md) | Components, privilege model, request-file protocol, data model, design history |
| [docs/roadmap.md](docs/roadmap.md) | Development plan and status |
| [docs/legacy-notes.md](docs/legacy-notes.md) | What the v0.1.x code actually does (input for migrations) |
| [docs/configuration.md](docs/configuration.md) | Environment variables and secrets |
| [docs/development.md](docs/development.md) | Local setup, tests, dependency updates |
| `docs/releasing.md` | Release process and image verification (Phase 8) |
| [SECURITY.md](SECURITY.md) | Security model, known limitations, reporting |
| [CHANGELOG.md](CHANGELOG.md) | Changes (Keep a Changelog) |
