# Development

## Requirements

- Python **3.14.x** with `venv`
  (Debian/Ubuntu: `sudo apt install python3.14-venv`).
- Docker with Compose v2 (images, Trivy, gitleaks).
- No internet access is needed by the tests: they generate certificates and use local servers.

## Local environment

```bash
python3.14 -m venv .venv && . .venv/bin/activate
pip install --require-hashes -r requirements/dev.txt
```

Without a local `venv`, the container helper is enough for everything:

```bash
scripts/dev.sh                         # ruff check + format check + pytest with coverage
scripts/dev.sh pytest -k config -q     # any command
scripts/dev.sh ruff format .           # format in place
```

## Running the stack from a checkout

`docker-compose.yml` pulls the released images from GHCR. `docker-compose.dev.yml` builds them
from the checkout instead, with local names (`tlsight-<component>:local`), so a local build never
replaces a released image:

```bash
GIT_COMMIT=$(git rev-parse --short HEAD) docker compose \
  -f docker-compose.yml -f docker-compose.dev.yml up -d --build
```

On a development host, put `COMPOSE_FILE=docker-compose.yml:docker-compose.dev.yml` into `.env`
once. Plain `docker compose ...` commands then use both files.

## Checks (same as CI)

```bash
ruff check . && ruff format --check .
pytest --cov --cov-report=term-missing        # coverage of src/tlsight only
```

Lint suppressions: `# noqa: S...` plus a comment explaining why.

```bash
# Secret scan over the history of the current branch
docker run --rm -v "$PWD":/repo ghcr.io/gitleaks/gitleaks:v8.30.1 git /repo --redact --log-opts=HEAD

# Dockerfile misconfiguration scan and Dockerfile lint
docker run --rm -v "$PWD":/src:ro -w /src aquasec/trivy:0.77.0 config --ignorefile .trivyignore .
docker run --rm -i ghcr.io/hadolint/hadolint:v2.16.1 hadolint - < docker/web.Dockerfile

# Image scan and image best practices
docker build -f docker/web.Dockerfile -t tlsight-web:local .   # also worker, edge/Dockerfile
docker save tlsight-web:local -o /tmp/image.tar
docker run --rm -v /tmp:/w aquasec/trivy:0.77.0 image --input /w/image.tar \
  --severity HIGH,CRITICAL --ignore-unfixed
docker run --rm -v /tmp:/w -v "$PWD/.dockleignore":/.dockleignore:ro -w / \
  goodwithtech/dockle:v0.4.15 --input /w/image.tar --accept-file settings.py --exit-level warn
```

Use the digests from `.github/workflows/ci.yml` when the result must match CI exactly.
Trivy exceptions go to `.trivyignore` with a reason and `exp:` date. Dockle exceptions go to
`.dockleignore` with a reason.

## Dependencies

- Direct dependencies only in `requirements/*.in`, each with a reason in a comment.
  New runtime dependencies need the maintainer's approval.
- Lock files are generated, never edited by hand (with Python 3.14, for example in the
  container above):

  ```bash
  pip-compile --generate-hashes --strip-extras requirements/web.in    -o requirements/web.txt
  pip-compile --generate-hashes --strip-extras requirements/worker.in -o requirements/worker.txt
  pip-compile --generate-hashes --strip-extras --allow-unsafe requirements/dev.in -o requirements/dev.txt
  ```

  `dev.in` is constrained by `web.txt` and `worker.txt`, so compile those first.
- Install only with `pip install --require-hashes`.

## Updates (Dependabot)

Dependabot opens weekly pull requests (Mondays) for pip, Docker base images, Compose and GitHub
Actions. Minor and patch updates are grouped, majors come separately. Python is held at 3.14.x
and HAProxy at the 3.4 LTS branch. TLSight's own images in `docker-compose.yml` are skipped,
because the release commit sets them.

Dependabot does **not** update the Trivy, gitleaks, Hadolint and Dockle image digests in `ci.yml` and
`release.yml` (`env:` values). Update them by hand, for example monthly:

```bash
docker buildx imagetools inspect aquasec/trivy:<version> | grep -m1 Digest
```

GitHub Actions are pinned by commit SHA with the version in a comment.

## Merging

Work happens on `feature/<name>` branches. A branch is merged to `main` with `--no-ff` when CI
is green and the change was checked on a real host.

## Layout

```text
src/tlsight/common/   config, DB connections, IPC protocol, logging, version
src/tlsight/web/      Flask app, queries, metrics, templates/, static/
src/tlsight/worker/   loop, checker, targets, x509, alerts, mailer, requests, migrations/
tests/                    pytest with generated certificates, local TLS and SMTP servers
docker/                   web.Dockerfile, worker.Dockerfile, edge/ (Dockerfile, haproxy.cfg)
requirements/             *.in (direct deps) and hashed *.txt
```
