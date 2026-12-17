# Worker image: the only component that writes the DB, connects out, reads secrets and sends
# email (architecture, "Overview"). Holds only tlsight.common and tlsight.worker.
# Non-root UID 10001; Compose adds read_only, tmpfs /tmp, cap_drop ALL, no-new-privileges.
FROM python:3.14-slim@sha256:38252129834048ebaf378a26f982717f92dc6328708291e8638eb3d9c5940e58

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app

RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/* \
    && find / -xdev -type f -perm /6000 -exec chmod a-s {} + \
    && groupadd --system --gid 10001 app \
    && useradd --system --uid 10001 --gid app --no-create-home --home-dir /nonexistent \
       --shell /usr/sbin/nologin app \
    && install -d -o app -g app -m 0750 /data /ipc /logs /run/secrets

COPY requirements/worker.txt /tmp/requirements.txt
RUN pip install --require-hashes -r /tmp/requirements.txt \
    && rm /tmp/requirements.txt \
    && pip uninstall -y pip

WORKDIR /app
COPY src/tlsight/__init__.py tlsight/__init__.py
COPY src/tlsight/common tlsight/common
COPY src/tlsight/worker tlsight/worker
RUN python -m compileall -q /app

USER 10001:10001

# Healthy while the loop touches the heartbeat file (every second; a cycle checks requests
# between endpoints, so one slow endpoint stays well under the limit).
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD ["python", "-c", "import os,sys,time; sys.exit(0 if time.time() - os.path.getmtime('/tmp/worker-heartbeat') < 120 else 1)"]

CMD ["python", "-m", "tlsight.worker"]

ARG GIT_COMMIT=""
ARG BUILD_DATE=""
ENV GIT_COMMIT=${GIT_COMMIT} \
    BUILD_DATE=${BUILD_DATE}
LABEL org.opencontainers.image.title="tlsight-worker" \
      org.opencontainers.image.source="https://github.com/stepaahip/tlsight" \
      org.opencontainers.image.revision="${GIT_COMMIT}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.licenses="MIT"
