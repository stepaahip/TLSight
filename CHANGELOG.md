# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
A release is a git tag `vX.Y.Z` on `main`. Its section below becomes the GitHub Release notes.

## [Unreleased]

## [1.1.0] - 2026-12-18

### Added

- **Logs** page with the newest 500 entries of the worker, web or access log, newest first,
  with a minimum level, a search and a switch for health checks.
- A × button in the search field clears the search. Esc does the same.

### Changed

- The page header and footer show only the version. The commit is on the About page.

### Fixed

- A check cycle that was due while the host was asleep runs right after wake-up.

### Security

- Responses carry a `Permissions-Policy` header that turns off browser features the UI does
  not use (camera, microphone, geolocation and others), and `Cross-Origin-Embedder-Policy`.
- The web and worker images contain no setuid or setgid programs.

## [1.0.0] - 2026-12-14

First public release.

### Added

- **Endpoints** by host name, port and an optional connect IP (SNI is always the host name).
  Duplicates are refused. CSV import and export of the endpoint list.
- **Checks** on a schedule (every 12 hours by default), on demand for one, several or all
  endpoints, and ad hoc through the API without saving the host. Every check stores all
  resolved addresses and the address that was used.
- **Certificate details:** expiry and days left, subject, issuer, serial, SAN, SHA-256
  fingerprint, key type and size, signature algorithm, trust and host name status.
- **Endpoint page** with the presented and the verified chain and the check history. Each
  certificate or the whole chain can be downloaded as PEM, DER, PEM bundle, PKCS#7 or ZIP.
- **Custom CA** per endpoint for hosts signed by a private CA.
- **Main page** with search, sorting, a short issuer name, bulk actions (check, enable,
  disable, delete), the time of the last and the next check cycle.
- **Email alerts** (optional, off by default) at 30, 14, 7 and 1 days before expiry, on expiry
  and on recovery, without duplicates. Failed emails are retried for 24 hours. A test email can
  be sent from the Settings page.
- **Settings page** for the theme, check interval, history retention, email alerts, alert
  thresholds and log level. Changes apply without a restart.
- **Light and dark theme**, following the system by default.
- **Prometheus metrics** at `/metrics`: expiry, days left, trust, check results, alert emails,
  worker heartbeat and build info.
- **Backup and restore** commands, and an automatic backup before database upgrades.
- Rotated log files in Docker volumes, with one line per event.
- Images for `linux/amd64` and `linux/arm64` in GitHub Container Registry. Every GitHub Release
  has `docker-compose.yml` and `env.example` attached, so TLSight can be installed without the
  source code.

### Security

- Three containers separated by privilege. Only the worker has outbound network, database
  write access and the SMTP password. The web UI has read-only database access, no internet
  access and no secrets. The HAProxy edge is the only published port, bound to `127.0.0.1`.
- Every action from the UI is a small request file that the worker validates field by field.
- Protection against SSRF: every check resolves the host again and refuses private, loopback,
  link-local and reserved addresses unless a private network is explicitly allowed.
- An unverified certificate is never shown as trusted. Trust comes from a separate verifying
  handshake.
- SMTP only over TLS with a verified server certificate. The password is stored in a volume
  that only the worker can read, never in an environment variable.
- Values from the request (client address, path) are escaped in the access log, so a request
  cannot forge or split log lines.
- Protection against DNS rebinding and cross-site requests: a `Host` allow list and a required
  `X-Requested-By` header on every change. Content Security Policy without inline code.
- Hardened containers: non-root user, read-only root filesystem, all capabilities dropped,
  `no-new-privileges`, health checks.
- Supply chain: lock files with hashes, base images and GitHub Actions pinned by digest or
  commit SHA, weekly Dependabot updates.
- CI: ruff with bandit security rules, tests with coverage, gitleaks, Trivy scans of the images
  and Dockerfiles, a weekly scheduled run. Release images are scanned before they are pushed
  and carry an SBOM.
- `SECURITY.md` with the security model, known limitations and how to report a vulnerability.

[Unreleased]: https://github.com/stepaahip/tlsight/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/stepaahip/tlsight/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/stepaahip/tlsight/releases/tag/v1.0.0
