# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- Web UI is published on `127.0.0.1` only (was all interfaces, without authentication).
- SMTP settings, SMTP password and `FERNET_KEY` are no longer passed to the web container.
- `.gitignore` and `.dockerignore` added: `.env`, secrets, databases and logs are no longer
  committed or copied into images.

### Added

- Documentation: README, `CLAUDE.md`, `docs/architecture.md`, `docs/roadmap.md`,
  `docs/legacy-notes.md` (actual v0.1.0 behaviour and schema), this changelog.
- `.env.example` lists all variables used by v0.1.x (without values).

### Removed

- Old Ukrainian README; its verified facts moved to `docs/legacy-notes.md`.

## [0.1.0] - 2026-12-06

Legacy baseline before the restructuring: Flask web + scheduler container, SQLite, TLS expiry
checks, email alerts, Prometheus metrics. See `docs/legacy-notes.md`.

[Unreleased]: https://github.com/stepaahip/ssl-expiry-monitor/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/stepaahip/ssl-expiry-monitor/releases/tag/v0.1.0
