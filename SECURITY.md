# Security policy

## Reporting a vulnerability

- When the repository is public: use GitHub **private vulnerability reporting**
  (Security → Report a vulnerability). Do not open a public issue.
- While the repository is private (private vulnerability reporting is not available for private
  repositories): report to the repository owner directly on GitHub.

Include the affected version (`/health`, first log line or image tag), steps to reproduce and
the impact. Do not include real credentials.

## Supported versions

Only the latest release receives fixes.

## Security model

The service opens TLS connections to hosts supplied by users and holds SMTP credentials. The
design ([docs/architecture.md](docs/architecture.md)) separates privileges:

- **worker** is the only component with outbound network, database write access and the SMTP
  secret; it validates every request and applies a target policy (SSRF control) on every check.
- **web** is read-only, has no internet access and holds no secrets.
- **edge** is the only published port, bound to `127.0.0.1`.

Input limits: request bodies and request/result files ≤ 4 KiB (requests that may carry a custom
CA file, add and CA upload, ≤ 32 KiB), strict per-field validation in
the worker, `X-Requested-By` on state-changing requests, `TRUSTED_HOSTS` on every route, CSP
without inline code. At most `MAX_ENDPOINTS` (default 1000) endpoints; a CSV import is at most
500 rows / 64 KiB and every row passes the same checks as a manual add. The CSV export
neutralises cells that a spreadsheet would run as a formula. The Compose networks use fixed
subnets and the worker refuses to start when `ALLOWED_PRIVATE_NETWORKS` overlaps them, so the
checker cannot be pointed at the project's own containers. Secret-looking values and URL
credentials are masked in logs, worker results and API error texts (a safety net: code does
not pass secrets there). Uploaded custom CA files are parsed only by the worker (`cryptography`)
and must contain 1–5 CA or self-signed certificates; an endpoint with a custom CA is verified
against it only, so a CA uploaded for one endpoint never affects another.

## Known limitations

- **No authentication.** The UI and API are published on `127.0.0.1` only. Do not expose them to
  a network until TLS and authentication on `edge` exist (roadmap Phase 9).
- edge is attached to a non-internal network because Docker cannot publish a port otherwise;
  HAProxy makes no outbound connections.
- The SMTP password is a plain file in the `smtp-secret` volume (mode `0400`, read-only in the
  worker): anyone with root or Docker access on the host can read it. Use an app password
  limited to sending mail.
- Images are signed with cosign (keyless) only from the first release after the repository is
  public; earlier images are not signed.

## Handling secrets

Never commit `.env`, `secrets/`, databases or logs (enforced by `.gitignore`, checked by
gitleaks in CI). The SMTP password is never an environment variable: it is stored with
`docker compose run --rm smtp-password` (docs/configuration.md). Logs and API responses must not contain secrets.
