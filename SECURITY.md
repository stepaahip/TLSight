# Security policy

## Reporting a vulnerability

- When the repository is public: use GitHub **private vulnerability reporting**
  (Security → Report a vulnerability). Do not open a public issue.
- While the repository is private (private vulnerability reporting is not available for private
  repositories): report to the repository owner directly on GitHub.

Include the affected version (`/health`, first log line or image tag), steps to reproduce and
the impact. Do not include real credentials.

## Supported versions

Only the latest release receives fixes. Before `v1.0.0` the project is under restructuring
(see [docs/roadmap.md](docs/roadmap.md)).

## Security model

The service opens TLS connections to hosts supplied by users and holds SMTP credentials. The
target design ([docs/architecture.md](docs/architecture.md)) separates privileges:

- **worker** is the only component with outbound network, database write access and the SMTP
  secret; it validates every request and applies a target policy (SSRF control) on every check.
- **web** is read-only, has no internet access and holds no secrets.
- **edge** is the only published port, bound to `127.0.0.1`.

## Known limitations (current state, v0.1.x)

- **No authentication.** The UI and API are published on `127.0.0.1` only. Do not expose them to
  a network until TLS and authentication on `edge` exist (roadmap Phase 9).
- **No target policy yet.** The legacy web process connects to any host and port given to it
  (`/api/check`, `/api/endpoints`). Anyone who can reach the UI can make the server open TCP
  connections (SSRF). Fixed in Phases 2 and 4.
- **No CSRF / Host header checks yet** (Phase 4).
- **Legacy SMTP storage.** The SMTP password is stored in SQLite encrypted with `FERNET_KEY`,
  and the key sits in the same container. Replaced by a Docker secret file in Phase 2.
- Containers run as root with a writable filesystem (Phase 3).
- Trust status is not checked: certificates are read without verification (Phase 5).

## Handling secrets

Never commit `.env`, `secrets/`, databases or logs (enforced by `.gitignore`, checked by
gitleaks in CI from Phase 1). Logs and API responses must not contain secrets.
