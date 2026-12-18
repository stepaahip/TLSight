# Security policy

## Reporting a vulnerability

Use GitHub **private vulnerability reporting** (Security → Report a vulnerability). Do not
open a public issue.

Include the affected version (`/health`, first log line or image tag), steps to reproduce and
the impact. Do not include real credentials.

## Supported versions

Only the latest release receives fixes.

## Security model

TLSight opens TLS connections to hosts entered by users and holds an SMTP password. Its
containers are separated by privilege ([docs/architecture.md](docs/architecture.md)):

- **worker** is the only container with outbound network, database write access and the SMTP
  password. It validates every request and applies a target policy against SSRF on every
  check.
- **web** has read-only database access, no internet access and no secrets.
- **edge** is the only published port, bound to `127.0.0.1`.

Further controls:

- Request bodies and request files are limited to 4 KiB (32 KiB for a custom CA upload), and
  the worker validates every field.
- State-changing requests need the `X-Requested-By` header. Every route checks the `Host`
  header against `TRUSTED_HOSTS`. The Content Security Policy allows no inline code.
  A Permissions Policy turns off browser features the UI does not use.
- At most `MAX_ENDPOINTS` (default 1000) endpoints. A CSV import has at most 500 rows and
  64 KiB, and every row is checked like a manual add. The CSV export neutralises cells that a
  spreadsheet would run as a formula.
- The worker refuses to start when `ALLOWED_PRIVATE_NETWORKS` overlaps the subnets of
  TLSight's own containers, so checks can never reach them.
- Secret-looking values and passwords in URLs are masked in logs, results and API errors.
- Custom CA files are parsed only by the worker and must contain 1 to 5 CA or self-signed
  certificates. A custom CA applies to its own endpoint only.

## Known limitations

- **No authentication.** The UI and API are published on `127.0.0.1` only. Do not expose them
  to a network until authentication and TLS are added (see the roadmap). Everyone who can open
  the UI can also read the logs on the Logs page. Secrets are masked there as in the files.
- edge is attached to a network with internet access, because Docker cannot publish a port
  from an internal network. HAProxy makes no outbound connections.
- The SMTP password is a plain file in the `smtp-secret` volume (mode `0400`, read-only in the
  worker). Anyone with root or Docker access on the host can read it. Use an app password that
  can only send mail.

## Handling secrets

Never commit `.env`, databases or logs. `.gitignore` excludes them, and gitleaks checks every
CI run. The SMTP password is never an environment variable. It is stored with
`docker compose run --rm smtp-password` ([docs/configuration.md](docs/configuration.md#smtp-password)).
