# Legacy image (v0.1.x) for both web and scheduler. Replaced in Phase 3 by
# docker/web.Dockerfile and docker/worker.Dockerfile (non-root, read-only, health checks).
FROM python:3.14-slim@sha256:f57c4c23b985d95deea5bc5249e2f9c8a512b4cc9d5d3fd31900cbd2f5f0a604

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# OS security updates on top of the pinned base (Debian fixes land before a new base digest).
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

# Hash-checked install, then remove pip (and its vendored packages): not needed at runtime.
COPY requirements/web.txt requirements/worker.txt /tmp/requirements/
RUN pip install --require-hashes -r /tmp/requirements/web.txt -r /tmp/requirements/worker.txt \
    && rm -rf /tmp/requirements \
    && pip uninstall -y pip

COPY app ./app

# Build metadata last (changes on every commit; keeps the layers above cached).
ARG GIT_COMMIT=""
ENV GIT_COMMIT=${GIT_COMMIT}

EXPOSE 8000

# Compose overrides the command for both services.
CMD ["gunicorn", "-w", "1", "-k", "gthread", "--threads", "8", "-b", "0.0.0.0:8000", "app.main:app"]
