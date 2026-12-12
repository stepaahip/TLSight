"""Gunicorn entry point: `gunicorn tlsight.web.wsgi:app` (workers=1, gthread)."""

from tlsight.web.app import create_app

app = create_app()
