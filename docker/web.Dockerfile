# Web image: Flask UI, read API, /metrics, /health (architecture, "Overview").
# Holds only tlsight.common and tlsight.web: no worker, TLS-check or SMTP code.
# Non-root UID 10001; Compose adds read_only, tmpfs /tmp, cap_drop ALL, no-new-privileges.
FROM python:3.14-slim@sha256:38252129834048ebaf378a26f982717f92dc6328708291e8638eb3d9c5940e58

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app

# OS security updates on top of the pinned base; no setuid/setgid programs; the app user;
# mount points owned by it (a new named volume copies this ownership).
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/* \
    && find / -xdev -type f -perm /6000 -exec chmod a-s {} + \
    && groupadd --system --gid 10001 app \
    && useradd --system --uid 10001 --gid app --no-create-home --home-dir /nonexistent \
       --shell /usr/sbin/nologin app \
    && install -d -o app -g app -m 0750 /data /ipc /logs

# Hash-checked install, then remove pip: not needed at runtime.
COPY requirements/web.txt /tmp/requirements.txt
RUN pip install --require-hashes -r /tmp/requirements.txt \
    && rm /tmp/requirements.txt \
    && pip uninstall -y pip

WORKDIR /app
COPY src/tlsight/__init__.py tlsight/__init__.py
COPY src/tlsight/common tlsight/common
COPY src/tlsight/web tlsight/web
# Byte-code at build time: the root filesystem is read-only at runtime.
RUN python -m compileall -q /app

USER 10001:10001
EXPOSE 8000

# Host "localhost" must stay in TRUSTED_HOSTS (it is in the default).
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import http.client,sys; c=http.client.HTTPConnection('127.0.0.1', 8000, timeout=4); c.request('GET', '/health', headers={'Host': 'localhost'}); sys.exit(0 if c.getresponse().status == 200 else 1)"]

# One Gunicorn worker (one writer per log file, architecture, "Logging"), threads for concurrency.
# Gunicorn logs to stdout only; app.log and access.log are written by the app.
# --no-control-socket: the control interface (Gunicorn 25+) is not used, and its socket in the
# home directory cannot be created on the read-only root filesystem (ERROR at every start).
CMD ["gunicorn", "--workers", "1", "--worker-class", "gthread", "--threads", "8", \
     "--bind", "0.0.0.0:8000", "--timeout", "60", "--graceful-timeout", "30", \
     "--keep-alive", "5", "--worker-tmp-dir", "/tmp", "--no-control-socket", \
     "tlsight.web.wsgi:app"]

# Build metadata last (changes on every commit; keeps the layers above cached).
ARG GIT_COMMIT=""
ARG BUILD_DATE=""
ENV GIT_COMMIT=${GIT_COMMIT} \
    BUILD_DATE=${BUILD_DATE}
LABEL org.opencontainers.image.title="tlsight-web" \
      org.opencontainers.image.source="https://github.com/stepaahip/tlsight" \
      org.opencontainers.image.revision="${GIT_COMMIT}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.licenses="MIT"
