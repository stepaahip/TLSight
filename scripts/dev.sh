#!/bin/sh
# Run a command in a throwaway python:3.14-slim container with requirements/dev.txt installed
# (hash-checked). No local Python needed. Examples:
#   scripts/dev.sh                      # lint + format check + tests with coverage
#   scripts/dev.sh pytest -k config     # any command
set -eu
cd "$(dirname "$0")/.."
if [ "$#" -eq 0 ]; then
  set -- sh -c 'ruff check . && ruff format --check . && pytest --cov --cov-report=term-missing'
fi
exec docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -e COVERAGE_FILE=/tmp/.coverage \
  -e RUFF_NO_CACHE=true -e PYTHONDONTWRITEBYTECODE=1 \
  -v "$PWD":/src -w /src python:3.14-slim sh -c '
    python -m venv /tmp/v && . /tmp/v/bin/activate &&
    pip install -q --disable-pip-version-check --require-hashes -r requirements/dev.txt >/dev/null &&
    exec "$@"' sh "$@"
