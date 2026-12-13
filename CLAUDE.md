# CLAUDE.md — working rules for tlsight

Read `docs/architecture.md` and `docs/roadmap.md` before any change. If the code disagrees with
the docs, the code is the fact: report the difference, do not silently "fix" either side.

## Communication

- Talk to the owner in **Ukrainian**.
- Everything written to the repository is **English**: code, comments, docs, commit messages,
  PR descriptions, CHANGELOG.
- Answers: clear, precise, moderately short. No narration of your reasoning.
- If something is unclear, ask. Do not guess requirements.

## Workflow

1. Before each step: say **what** and **why**, list open questions, wait for the answer.
2. Work on `feature/<name>` branches; merge to `main` with `--no-ff` after local tests and a
   check on a real host. No release branches. SemVer tags `vX.Y.Z`.
3. Every finished item: tests, docs, `CHANGELOG.md` `[Unreleased]` (Keep a Changelog),
   `docs/roadmap.md` updated. Mark `[x]` **only when verified**; say how it was verified.
4. Docs change in the same branch as the behaviour.
5. Commits and PRs: **no AI attribution** (no `Co-Authored-By`, no "Generated with" lines).
6. Never commit `.env`, `secrets/`, `*.db`, keys, passwords, logs.
7. A rule in this file may be dropped only by an explicit owner decision, recorded in the
   "Exceptions" table below with the reason.

## Architecture rules (non-negotiable)

- **worker** is the only component that: writes the database, opens outbound connections,
  reads secrets, sends email, runs migrations.
- **web** opens SQLite with `file:...?mode=ro`, has the data volume mounted `:ro`, is attached
  only to the internal `app` network, and holds no secrets. It never writes to the DB and never
  imports network/TLS/SMTP code.
- web → worker communication is **only** request files on the `ipc` volume (architecture §5).
  No HTTP API between services, no shared mutable state other than the DB (worker writes) and
  `ipc`.
- **edge** is the only container with a published port, bound to `127.0.0.1`.
- `endpoints.id` is a stable primary key. Never renumber IDs; UI row numbers are presentation only.
- Schema changes only through numbered migrations; never edit an applied migration.
- Unknown values are `None`/`NULL` (and absent metrics), never `0` or `""`.

## Security rules (non-negotiable)

- Validate every field of every request file in the worker: UUID4 regex, action allow list,
  ints are `int` and not `bool`, booleans are real `bool`, no unknown keys, size ≤ 4 KiB,
  TTL, queue limit. Reject and log everything else.
- Target policy (architecture §6) is applied in the worker on **every** check, not only on add.
  Connect to the address that was validated; never resolve twice.
- Less safe options are opt-in, documented, and logged as WARNING at startup.
- SQL: constant statements with parameters only. No string formatting/concatenation in SQL.
- Templates auto-escape; no `|safe` on user or certificate data; no inline scripts (CSP).
- State-changing requests require the `X-Requested-By` header; `TRUSTED_HOSTS` on every route.
- Logging (architecture §11): web and worker write to rotated files in `/logs` **and** stdout;
  one writing process per file (Gunicorn `workers=1`, file handlers only in the worker process);
  each component mounts only its own log volume (`logs-<component>`).
- Never log or return secrets. Mask secret-looking names and URL credentials.
- `CERT_NONE` handshakes are for reading certificates only; trust status comes from a separate
  verifying handshake. Never present an unverified chain as verified.
- Containers: non-root UID 10001 (edge: image user), `read_only: true` + `tmpfs: /tmp`,
  `cap_drop: [ALL]`, `no-new-privileges:true`, never `privileged`, health checks, log rotation.
- Tests never touch the internet or real endpoints: use generated certificates and local TLS
  servers.

## Dependencies and supply chain

- Runtime deps are minimal: web = Flask, Gunicorn; worker = cryptography. Anything new needs a
  stated reason in the `.in` file comment and owner approval.
- Only direct deps in `requirements/*.in`; lock with `pip-compile --generate-hashes`; install with
  `pip install --require-hashes`; never edit `.txt` lock files by hand.
- Base images and tool images pinned by tag + digest; GitHub Actions pinned by commit SHA with
  the version in a comment.
- Python line held at 3.14.x.
- Lint suppressions: `# noqa: S...` plus a comment why. Trivy exceptions in `.trivyignore` with a
  reason and `exp:` date.

## Commands

```bash
# local environment
python3.14 -m venv .venv && . .venv/bin/activate
pip install --require-hashes -r requirements/dev.txt

# lint, format, tests
ruff check . && ruff format --check .
pytest --cov=tlsight --cov-report=term-missing

# lock files
pip-compile --generate-hashes requirements/web.in    -o requirements/web.txt
pip-compile --generate-hashes requirements/worker.in -o requirements/worker.txt
pip-compile --generate-hashes requirements/dev.in    -o requirements/dev.txt

# containers
docker compose config -q                              # without -q values (secrets) are printed
# docker-compose.yml pulls released images; docker-compose.dev.yml builds from the checkout
# (dev host: COMPOSE_FILE=docker-compose.yml:docker-compose.dev.yml in .env)
GIT_COMMIT=$(git rev-parse --short HEAD) docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d --build
docker compose ps
docker compose logs -f worker
docker compose exec worker tail -f /logs/worker.log       # log files are in named volumes
docker compose --profile tools run --rm sqlite        # read-only DB shell

# isolation check (must fail)
docker compose exec web python -c "import socket; socket.create_connection(('1.1.1.1', 443), 3)"
```

Environment changes need `docker compose up -d` (recreate), not `restart`. Check interpolation
with `docker compose config` (`${VAR:-default}` takes shell/`.env` values first).

## Repository layout (target)

```text
src/tlsight/common/   config, db connections (ro/rw), ipc schema + validation, logging, version
src/tlsight/web/      Flask app, routes, metrics, templates/, static/ (vendored Bootstrap)
src/tlsight/worker/   loop, checker (TLS), x509, targets (policy), alerts, mailer, migrations/
tests/                    unit + integration (generated certs, local TLS server)
docker/                   web.Dockerfile, worker.Dockerfile, edge/ (Dockerfile, haproxy.cfg)
requirements/             web/worker/dev .in + hashed .txt
docs/                     architecture, roadmap, configuration, development, releasing, metrics
.github/                  workflows/ci.yml, workflows/release.yml, dependabot.yml
```

## Exceptions to the baseline

| Date | Rule dropped or changed | Reason | Owner decision |
|---|---|---|---|
| 2026-12-06 | SonarQube quality gate | Private repo; SonarQube Cloud is paid for private projects. Revisit if public | yes |
| 2026-12-06 | Starlette `TrustedHostMiddleware` → Flask `TRUSTED_HOSTS` | Keep Flask (fewer changes, same control) | yes |
| 2026-12-09 | "Never edit an applied migration" | Until `v1.0.0` (no production data) `001_initial.sql` is edited in place and the dev DB is deleted after schema changes (roadmap D35). From `v1.0.0` the rule applies in full | yes |
| 2026-12-11 | Image signing (cosign) in releases | Keyless signing writes the repository name to Sigstore's public log; the repository is private until a release candidate. `release.yml` signs automatically once it is public (docs/releasing.md, Going public) | yes |
| 2026-12-07 | GitHub rulesets / branch protection and Code scanning (SARIF upload) | GitHub Free does not provide them for private repos. Instead: SARIF as a workflow artifact, Trivy table in the job summary, merge to `main` only with green CI. Revisit if the plan or visibility changes | yes |
| 2026-12-13 | Logs on a host bind mount `./logs/<component>` (D15) → a named volume per component (`logs-web`, `logs-worker`) | Docker creates a missing bind source as root, so a clean start failed for every user who skipped the `sudo install` step; named volumes get the image's owner (UID 10001) for any host user. Files, rotation and one volume per component stay | yes |
