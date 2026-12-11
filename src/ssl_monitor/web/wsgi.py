"""Gunicorn entry point: `gunicorn ssl_monitor.web.wsgi:app` (workers=1, gthread)."""

from ssl_monitor.web.app import create_app

app = create_app()
