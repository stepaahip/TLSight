# Roadmap

What each release delivers and what is planned next. Changes in detail are in
[CHANGELOG.md](../CHANGELOG.md).

## Release 1.0

- [x] Privilege-separated design: a read-only web UI without internet access or secrets, a
  worker that is the only component with outbound network, database write access and the SMTP
  password, and an HAProxy edge that is the only published port.
- [x] Endpoints by host name, port and an optional connect IP, with protection against
  internal targets (SSRF): private, loopback and cloud metadata addresses are refused unless
  explicitly allowed.
- [x] Scheduled and on-demand checks, an ad hoc check through the API, CSV import and export.
- [x] Main page with search, sorting, bulk actions (check, enable, disable, delete) and
  "Check all".
- [x] Endpoint page: certificate details, trust status, presented and verified chain, check
  history, downloads in PEM, DER, PKCS#7 and ZIP.
- [x] Custom CA per endpoint for hosts signed by a private CA.
- [x] Optional email alerts before expiry, on expiry and on recovery, without duplicates.
- [x] Settings page: theme, check interval, history retention, email alerts, alert thresholds
  and log level, applied without a restart.
- [x] Light and dark theme.
- [x] Prometheus metrics, rotated log files, backup and restore commands.
- [x] Hardened containers: non-root, read-only root filesystem, no capabilities, health checks.
- [x] CI: ruff with security rules, tests, gitleaks, Trivy scans of images and Dockerfiles,
  weekly scheduled run, Dependabot.
- [x] Release workflow: amd64 and arm64 images scanned before they are pushed to GitHub
  Container Registry, with an SBOM. The GitHub Release carries `docker-compose.yml` and
  `env.example`.
- [x] Release candidate `v1.0.0-rc.1`.
- [x] Public repository: protected `main` (merge only with green CI), private vulnerability
  reporting, SonarQube Cloud quality gate.
- [x] Release candidate `v1.0.0-rc.2`: images signed with cosign and built natively for arm64,
  Trivy results in the Security tab.
- [x] `v1.0.0`: first public release.

## Release 1.1

- [x] Clear button and Esc for the search on the main page.
- [x] A check cycle that was due while the host slept runs right after wake-up.
- [x] `Permissions-Policy` and `Cross-Origin-Embedder-Policy` headers.
- [x] Logs page: the newest worker, web and access log entries with a level filter and search.
- [x] CI: Dockerfile lint (Hadolint). Images without setuid and setgid programs.
- [x] Security checks of a running stack before each release candidate: OWASP ZAP baseline,
  Nuclei and a check that each container can reach only what it needs.
- [x] Release candidate `v1.1.0-rc.1`.
- [ ] `v1.1.0`.

## After 1.0

In order of priority:

1. **Authentication and TLS** on the edge, required before the UI may be reachable from other
   machines.
2. **Automated backups** of the database with retention.
3. **Endpoint groups** instead of one long list, possibly with alert recipients per group.
   Pinned endpoints stay at the top of the list, in an order that can be changed by moving
   them up and down.
4. **Alert email templates:** edit the subject and body of each alert on the Settings page,
   with placeholders and a preview.
5. **Domain security checks** shown on the endpoint page: CAA, DNSSEC, HSTS, unexpected
   certificates in CT logs, and SPF, DMARC and MTA-STS for mail domains.
6. **More options:** notification channels such as Slack and webhooks, alert thresholds per
   endpoint, checks of STARTTLS services (SMTP, IMAP).
7. **Kubernetes deployment** with a Helm chart.

## Not planned

- Thousands of endpoints or an external database server.
- Changing anything on the monitored hosts: TLSight only reads their certificates.
