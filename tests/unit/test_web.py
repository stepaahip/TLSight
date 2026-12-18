"""New web: read-only API, request files, security headers, metrics, isolation."""

import ast
import json
import logging
import os
import re
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

from tests.unit.test_service import SMTP, FakeChecker, FakeSender, add
from tlsight.common import ipc
from tlsight.common.clock import utc_now
from tlsight.common.config import LogConfig, WebConfig, WorkerConfig
from tlsight.common.db import connect_rw
from tlsight.common.version import FIRST_YEAR, PROJECT_URL, BuildInfo, __version__
from tlsight.web import app as app_module
from tlsight.web import metrics
from tlsight.web.app import create_app
from tlsight.worker import store
from tlsight.worker.migrate import migrate
from tlsight.worker.requests import RequestProcessor
from tlsight.worker.service import Worker

WEB_SRC = Path(__file__).parents[2] / "src" / "tlsight" / "web"
H = {"X-Requested-By": "tlsight"}


@pytest.fixture
def env(tmp_path):
    db = str(tmp_path / "app.db")
    migrate(db)
    with connect_rw(db) as conn:
        store.record_start(conn, "2026-12-10T00:00:00Z", "0.2.0-dev", None)
    ipc_dir = tmp_path / "ipc"
    ipc.ensure_dirs(ipc_dir)
    config = WebConfig(db_path=db, ipc_dir=str(ipc_dir), trusted_hosts=("localhost",))
    app = create_app(config, configure_logging=False)
    return app.test_client(), db, ipc_dir


def pending_requests(ipc_dir):
    files = sorted(ipc.requests_dir(ipc_dir).glob("*.json"))
    return [json.loads(f.read_bytes()) for f in files]


def insert_check(db, endpoint_id, **values):
    row = {
        "checked_at": "2026-12-10T01:02:03Z",
        "trigger": "scheduled",
        "ok": 1,
        "error": None,
        "connected_ip": "192.0.2.2",
        "resolved_ips_json": '["192.0.2.1", "192.0.2.2"]',
        "not_after_utc": "2099-01-01T00:00:00Z",
        "subject": "CN=a.test",
        "issuer": "CN=CA",
    } | values
    with connect_rw(db) as conn:
        conn.execute(
            "INSERT INTO checks (endpoint_id, checked_at, trigger, ok, error, connected_ip,"
            " resolved_ips_json, not_after_utc, subject, issuer)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (endpoint_id, *row.values()),
        )


# -- pages and headers -------------------------------------------------------------------


def test_index_has_csp_and_no_inline_code(env):
    client, _, _ = env

    r = client.get("/")

    assert r.status_code == 200
    assert "script-src 'self'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Frame-Options"] == "DENY"
    assert r.headers["Cross-Origin-Embedder-Policy"] == "require-corp"
    assert "camera=()" in r.headers["Permissions-Policy"]
    html = r.get_data(as_text=True)
    assert f"v{__version__}" in html
    assert re.search(r"<script(?![^>]*\bsrc=)", html) is None
    assert "<style" not in html
    assert " style=" not in html
    assert " onclick=" not in html


def test_static_files_served(env):
    client, _, _ = env
    for name in ("app.js", "app.css"):
        with client.get(f"/static/{name}") as r:
            assert r.status_code == 200
            assert "Content-Security-Policy" in r.headers


def test_no_external_resources():
    for path in (WEB_SRC / "templates" / "index.html", WEB_SRC / "static" / "app.css"):
        assert "http://" not in path.read_text()
        assert "https://" not in path.read_text()
    assert ".innerHTML" not in (WEB_SRC / "static" / "app.js").read_text()


def test_untrusted_host_is_refused(env):
    client, _, _ = env
    assert client.get("/", headers={"Host": "evil.example"}).status_code == 400


def test_health(env, tmp_path):
    client, _, _ = env
    r = client.get("/health")
    assert (r.status_code, r.json["status"]) == (200, "ok")
    assert r.headers["Cache-Control"] == "no-store"

    missing = WebConfig(db_path=str(tmp_path / "none.db"), trusted_hosts=("localhost",))
    r = create_app(missing, configure_logging=False).test_client().get("/health")
    assert r.status_code == 503


# -- read API ----------------------------------------------------------------------------


def test_list_endpoints(env):
    client, db, _ = env
    first = add(db, "a.test")
    second = add(db, "b.test", enabled=False)
    insert_check(db, first)
    insert_check(db, first, checked_at="2026-12-10T02:00:00Z", not_after_utc="2026-12-01T00:00:00Z")
    insert_check(
        db,
        second,
        ok=0,
        error="Connection refused",
        not_after_utc=None,
        subject=None,
        issuer=None,
        resolved_ips_json=None,
    )

    data = client.get("/api/endpoints").json

    a, b = data["endpoints"]
    assert a["id"] == first
    assert a["last_checked_at"] == "2026-12-10T02:00:00Z"  # latest check
    assert a["last_ok"] is True
    assert a["days_left"] < 0
    assert a["resolved_ips"] == ["192.0.2.1", "192.0.2.2"]
    assert a["connected_ip"] == "192.0.2.2"
    assert (b["enabled"], b["last_ok"], b["last_error"]) == (False, False, "Connection refused")
    assert (b["days_left"], b["resolved_ips"], b["subject"]) == (None, None, None)
    assert data["worker"]["version"] == "0.2.0-dev"


def test_never_checked_endpoint(env):
    client, db, _ = env
    add(db, "a.test")

    [ep] = client.get("/api/endpoints").json["endpoints"]

    assert (ep["last_checked_at"], ep["last_ok"], ep["days_left"]) == (None, None, None)


# -- actions become request files ----------------------------------------------------------


def test_add_writes_request(env):
    client, _, ipc_dir = env

    r = client.post("/api/endpoints", json={"host": "  a.test ", "connect_ip": " "}, headers=H)

    assert r.status_code == 202
    [req] = pending_requests(ipc_dir)
    assert req["id"] == r.json["request_id"]
    assert (req["action"], req["params"]) == ("add_endpoint", {"host": "a.test", "port": 443})


@pytest.mark.parametrize(
    ("method", "url", "body", "action", "params"),
    [
        (
            "patch",
            "/api/endpoints/3",
            {"enabled": False},
            "update_endpoint",
            {"endpoint_id": 3, "enabled": False},
        ),
        ("delete", "/api/endpoints/3", None, "delete_endpoint", {"endpoint_id": 3}),
        ("post", "/api/endpoints/3/check", None, "check_endpoint", {"endpoint_id": 3}),
        (
            "post",
            "/api/check",
            {"host": "a.test", "port": 8443, "connect_ip": "192.0.2.1"},
            "adhoc_check",
            {"host": "a.test", "port": 8443, "connect_ip": "192.0.2.1"},
        ),
        ("post", "/api/test-email", None, "send_test_email", {}),
        (
            "post",
            "/api/settings",
            {"values": {"THEME": "dark", "ALERT_TO": None}},
            "set_settings",
            {"values": {"THEME": "dark", "ALERT_TO": None}},
        ),
        (
            "post",
            "/api/endpoints/check",
            {"endpoint_ids": [3, 1]},
            "check_endpoints",
            {"endpoint_ids": [3, 1]},
        ),
        ("post", "/api/endpoints/check-all", None, "check_all", {}),
        (
            "post",
            "/api/endpoints/enabled",
            {"endpoint_ids": [2], "enabled": True},
            "update_endpoints",
            {"endpoint_ids": [2], "enabled": True},
        ),
        (
            "post",
            "/api/endpoints/delete",
            {"endpoint_ids": [2, 5]},
            "delete_endpoints",
            {"endpoint_ids": [2, 5]},
        ),
    ],
)
def test_actions_write_requests(env, method, url, body, action, params):
    client, _, ipc_dir = env

    r = getattr(client, method)(url, json=body, headers=H)

    assert r.status_code == 202
    [req] = pending_requests(ipc_dir)
    assert (req["action"], req["params"]) == (action, params)


def test_import_writes_one_request_per_chunk(env):
    client, _, ipc_dir = env
    rows = [{"host": " a.test "}, {"host": "b.test", "port": 8443, "connect_ip": "192.0.2.1"}]

    r = client.post("/api/endpoints/import", json={"rows": rows}, headers=H)

    assert r.status_code == 202
    [req] = pending_requests(ipc_dir)
    assert req["action"] == "import_endpoints"
    assert req["params"]["rows"] == [
        {"host": "a.test", "port": 443, "connect_ip": None},
        {"host": "b.test", "port": 8443, "connect_ip": "192.0.2.1"},
    ]
    assert client.post("/api/endpoints/import", json={"rows": rows}).status_code == 403


def test_export_csv(env):
    client, db, _ = env
    add(db, "a.test")
    off = add(db, "b.test", enabled=False)
    with connect_rw(db) as conn:
        conn.execute("UPDATE endpoints SET connect_ip = '192.0.2.1' WHERE id = ?", (off,))

    with client.get("/api/endpoints/export.csv") as r:
        assert r.status_code == 200
        assert r.mimetype == "text/csv"
        assert r.headers["Cache-Control"] == "no-store"
        disposition = r.headers["Content-Disposition"]
        assert re.fullmatch(r'attachment; filename="tlsight-endpoints-\d{8}\.csv"', disposition)
        assert r.get_data(as_text=True) == (
            "host;port;connect_ip\r\na.test;443;\r\nb.test;443;192.0.2.1\r\n"
        )


def test_export_neutralises_formula_cells():
    from tlsight.web import csvfile

    text = csvfile.export([("=cmd", 443, "@x"), ("a;b", 443, None)])

    assert text.splitlines()[1:] == ["'=cmd;443;'@x", '"a;b";443;']


def test_last_error_is_masked(env):
    client, db, _ = env
    endpoint_id = add(db, "a.test")
    insert_check(db, endpoint_id, ok=0, error="failed: password=hunter2", not_after_utc=None)

    [ep] = client.get("/api/endpoints").json["endpoints"]

    assert "hunter2" not in ep["last_error"]


def test_index_shows_import_limits(env):
    client, _, _ = env

    html = client.get("/").get_data(as_text=True)

    assert 'data-max-rows="500"' in html
    assert 'data-max-bytes="65536"' in html
    assert "At most 500 rows and 64 KiB" in html


def test_state_change_needs_header(env):
    client, _, ipc_dir = env

    for method, url in [
        ("post", "/api/endpoints"),
        ("delete", "/api/endpoints/1"),
        ("patch", "/api/endpoints/1"),
        ("post", "/api/test-email"),
        ("post", "/api/settings"),
    ]:
        r = getattr(client, method)(url, json={"host": "a.test"})
        assert r.status_code == 403
        assert "X-Requested-By" in r.json["error"]
    r = client.post("/api/test-email", headers={"X-Requested-By": "other"})
    assert r.status_code == 403
    assert pending_requests(ipc_dir) == []


@pytest.mark.parametrize(
    ("method", "url", "kwargs", "status", "error"),
    [
        ("post", "/api/endpoints", {"json": {"host": "a", "port": "443"}}, 400, "integer"),
        ("post", "/api/endpoints", {"json": {"host": "a", "x": 1}}, 400, "unknown fields: x"),
        ("post", "/api/endpoints", {"json": ["a"]}, 400, "JSON object"),
        ("post", "/api/endpoints", {"json": {"host": ""}}, 400, "non-empty"),
        ("post", "/api/endpoints", {"data": "host=a"}, 415, "application/json"),
        ("patch", "/api/endpoints/1", {"json": {"enabled": "yes"}}, 400, "true or false"),
        ("patch", "/api/endpoints/1", {"json": {"enabled": True, "x": 1}}, 400, "enabled"),
        ("post", "/api/endpoints/0/check", {}, 400, "positive integer"),
        ("patch", "/api/endpoints/1", {"json": {"enabled": "a" * 5000}}, 413, ""),
        ("post", "/api/endpoints", {"json": {"host": "a" * 40000}}, 413, ""),
        ("get", "/api/nothing", {}, 404, ""),
        ("post", "/api/endpoints/import", {"json": {"rows": "a"}}, 400, '{"rows": [...]}'),
        ("post", "/api/endpoints/import", {"json": {"rows": [], "x": 1}}, 400, "rows"),
        ("post", "/api/endpoints/import", {"json": {"rows": []}}, 400, "list of 1-20"),
        ("post", "/api/endpoints/import", {"json": {"rows": ["a.test"]}}, 400, "rows[0].host"),
        (
            "post",
            "/api/endpoints/import",
            {"json": {"rows": [{"host": "a.test", "port": 443, "x": 1}]}},
            400,
            "unknown fields: x",
        ),
        ("post", "/api/settings", {"json": {"THEME": "dark"}}, 400, '{"values"'),
        ("post", "/api/settings", {"json": {"values": {"SMTP_HOST": "x"}}}, 400, "unknown"),
        ("post", "/api/settings", {"json": {"values": {"THEME": False}}}, 400, "null or text"),
        ("post", "/api/endpoints/check", {"json": {"ids": [1]}}, 400, '{"endpoint_ids": ...}'),
        ("post", "/api/endpoints/check", {"json": {"endpoint_ids": [1, 1]}}, 400, "duplicates"),
        (
            "post",
            "/api/endpoints/enabled",
            {"json": {"endpoint_ids": [1]}},
            400,
            '{"endpoint_ids": ..., "enabled": ...}',
        ),
        ("post", "/api/endpoints/delete", {"json": {"endpoint_ids": []}}, 400, "1-100"),
    ],
)
def test_bad_requests(env, method, url, kwargs, status, error):
    client, _, ipc_dir = env

    r = getattr(client, method)(url, headers=H, **kwargs)

    assert r.status_code == status
    assert error in r.json["error"]
    assert pending_requests(ipc_dir) == []


def test_queue_full(env):
    client, _, _ = env
    for _ in range(20):
        assert client.post("/api/test-email", headers=H).status_code == 202

    r = client.post("/api/test-email", headers=H)

    assert r.status_code == 429


def test_ipc_missing_is_503(env, tmp_path):
    _, db, _ = env
    config = WebConfig(db_path=db, ipc_dir=str(tmp_path / "nope"), trusted_hosts=("localhost",))
    client = create_app(config, configure_logging=False).test_client()

    assert client.post("/api/test-email", headers=H).status_code == 503


def test_poll_result(env):
    client, _, ipc_dir = env
    request_id = client.post("/api/test-email", headers=H).json["request_id"]

    assert client.get("/api/requests/not-a-uuid").status_code == 400
    r = client.get(f"/api/requests/{request_id}")
    assert (r.status_code, r.json) == (202, {"status": "pending"})

    ipc.write_result(ipc_dir, request_id, "send_test_email", "ok", now=utc_now())
    r = client.get(f"/api/requests/{request_id}")
    assert (r.status_code, r.json["status"]) == (200, "ok")
    assert client.get(f"/api/requests/{request_id}").status_code == 202  # served once


def test_web_and_worker_end_to_end(env):
    """UI flow: add → worker processes → poll → list shows the endpoint with its check."""
    client, db, ipc_dir = env
    worker = Worker(
        WorkerConfig(db_path=db, ipc_dir=str(ipc_dir), smtp=SMTP),
        check=FakeChecker(),
        send=FakeSender(),
    )
    processor = RequestProcessor(worker)

    request_id = client.post("/api/endpoints", json={"host": "a.test"}, headers=H).json[
        "request_id"
    ]
    processor.process()
    result = client.get(f"/api/requests/{request_id}").json
    assert result["status"] == "ok"

    again = client.post("/api/endpoints", json={"host": "A.TEST."}, headers=H).json["request_id"]
    processor.process()
    assert client.get(f"/api/requests/{again}").json["status"] == "exists"

    [ep] = client.get("/api/endpoints").json["endpoints"]
    assert (ep["id"], ep["host"], ep["last_ok"], ep["days_left"]) == (
        result["data"]["endpoint_id"],
        "a.test",
        True,
        90,
    )
    assert ep["resolved_ips"] == ["192.0.2.1", "2001:db8::1"]

    # CSV import: added without a check, then checked in the background.
    rows = [{"host": "b.test"}, {"host": "a.test"}, {"host": "c.test", "port": 22}]
    request_id = client.post("/api/endpoints/import", json={"rows": rows}, headers=H).json[
        "request_id"
    ]
    processor.process()
    data = client.get(f"/api/requests/{request_id}").json["data"]
    assert (len(data["added"]), data["exists"], [f["index"] for f in data["failed"]]) == (
        1,
        1,
        [2],
    )
    new = next(e for e in client.get("/api/endpoints").json["endpoints"] if e["host"] == "b.test")
    assert new["last_checked_at"] is None
    assert worker.check_unchecked() is True
    new = next(e for e in client.get("/api/endpoints").json["endpoints"] if e["host"] == "b.test")
    assert new["last_ok"] is True


# -- metrics -----------------------------------------------------------------------------


def test_metrics_endpoint(env):
    client, db, _ = env
    first = add(db, "a.test")
    add(db, "b.test", enabled=False)
    add(db, "never.test")
    insert_check(db, first)

    r = client.get("/metrics")

    assert r.status_code == 200
    assert r.headers["Content-Type"].startswith("text/plain; version=0.0.4")
    text = r.get_data(as_text=True)
    labels = f'endpoint_id="{first}",host="a.test",port="443",connect_ip=""'
    assert f"ssl_check_success{{{labels}}} 1" in text
    assert f"ssl_cert_not_after_timestamp_seconds{{{labels}}} 4070908800" in text
    assert 'tlsight_endpoints{state="disabled"} 1' in text
    assert 'tlsight_endpoints{state="enabled"} 2' in text
    assert "b.test" not in text  # disabled endpoints are not exported
    assert "never.test" not in text  # unknown values are absent
    assert "tlsight_worker_heartbeat_timestamp_seconds " in text
    assert f'tlsight_build_info{{component="web",version="{__version__}",commit=""}} 1' in text
    assert 'tlsight_alerts{status="pending"} 0' in text
    assert 'tlsight_alerts{status="failed"} 0' in text


def test_metrics_trust_worker_build_and_alerts():
    base = {
        "port": 443,
        "connect_ip": None,
        "enabled": True,
        "days_left": 10,
        "last_checked_at": "2026-12-10T00:00:00Z",
        "not_after_utc": "2026-12-20T00:00:00Z",
    }
    eps = [
        {**base, "id": 1, "host": "t.test", "last_ok": True, "trust_status": "trusted"},
        {**base, "id": 2, "host": "u.test", "last_ok": True, "trust_status": "hostname_mismatch"},
        {**base, "id": 3, "host": "e.test", "last_ok": True, "trust_status": "error"},
        {**base, "id": 4, "host": "f.test", "last_ok": False, "trust_status": None},
    ]
    status = {
        "heartbeat_at": "2026-12-10T00:00:00Z",
        "last_cycle_finished_at": None,
        "version": "0.4.0",
        "commit_sha": "abc1234",
    }

    text = metrics.render(eps, status, BuildInfo("0.4.0", None, None), {"sent": 3, "failed": 1})

    trusted = {
        line.split('host="')[1].split('"')[0]: line.rsplit(" ", 1)[1]
        for line in text.splitlines()
        if line.startswith("ssl_cert_trusted{")
    }
    assert trusted == {"t.test": "1", "u.test": "0"}  # error and failed checks: unknown
    assert 'tlsight_build_info{component="worker",version="0.4.0",commit="abc1234"} 1' in text
    assert 'tlsight_alerts{status="sent"} 3' in text
    assert 'tlsight_alerts{status="failed"} 1' in text
    assert 'tlsight_alerts{status="pending"} 0' in text


def test_metrics_label_escaping():
    ep = {
        "id": 1,
        "host": 'a"b\\c\nd',
        "port": 443,
        "connect_ip": None,
        "enabled": True,
        "last_checked_at": "2026-12-10T00:00:00Z",
        "last_ok": False,
        "not_after_utc": None,
        "days_left": None,
    }

    text = metrics.render([ep], None, BuildInfo("1.0.0", "abc", None))

    assert 'host="a\\"b\\\\c\\nd"' in text
    assert "ssl_check_success" in text
    assert "ssl_cert_days_left" not in text
    assert "heartbeat" not in text


# -- isolation (CLAUDE.md: web never imports network/TLS/SMTP code or the worker) ----------

FORBIDDEN = {"socket", "ssl", "smtplib", "http.client", "urllib.request", "tlsight.worker"}


def test_web_sources_do_not_import_network_code():
    for path in WEB_SRC.rglob("*.py"):
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            for name in names:
                assert not any(name == f or name.startswith(f + ".") for f in FORBIDDEN), (
                    f"{path.name} imports {name}"
                )


def test_importing_web_does_not_load_worker_or_smtp():
    code = (
        "import sys, tlsight.web.app, tlsight.common.ipc;"
        "print([m for m in sys.modules if m.startswith('tlsight.worker') or m == 'smtplib'])"
    )
    out = subprocess.run(  # noqa: S603 - fixed interpreter and code, no user input
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=True,
        env={**os.environ, "PYTHONPATH": str(WEB_SRC.parents[1])},
    )
    assert out.stdout.strip() == "[]"


def test_access_log_line(env, caplog):
    client, _, _ = env

    with caplog.at_level(logging.INFO, logger="tlsight.access"):
        client.get("/api/endpoints?q=secret", headers={"X-Forwarded-For": "192.0.2.50"})

    [line] = [r.getMessage() for r in caplog.records if r.name == "tlsight.access"]
    assert line.startswith('client=192.0.2.50 method=GET path="/api/endpoints" status=200')
    assert "secret" not in line


def test_access_log_cannot_be_forged_by_the_client(env, caplog):
    """Line breaks, quotes and control characters from the request stay on one escaped line."""
    client, _, _ = env
    forged = '1.2.3.4" method=GET path="/x" status=200\x1b[31m'

    with caplog.at_level(logging.INFO, logger="tlsight.access"):
        client.get('/no"such%0Apath', headers={"X-Forwarded-For": forged})

    [line] = [r.getMessage() for r in caplog.records if r.name == "tlsight.access"]
    assert not any(ch in line for ch in "\r\n\x1b")
    assert line.startswith('client=1.2.3.4\\" method=GET path=\\"/x\\" status=200\\x1b[31m ')
    assert 'path="/no\\"such\\npath" status=404' in line


def test_about_page_and_footer(env):
    client, _, _ = env

    about = client.get("/about")
    index = client.get("/").get_data(as_text=True)

    assert about.status_code == 200
    html = about.get_data(as_text=True)
    assert "TLS certificate expiry and trust monitor" in html
    assert f'href="{PROJECT_URL}/blob/main/docs/operations.md"' in html
    assert re.search(r"<script(?![^>]*\bsrc=)", html) is None
    for page in (html, index):
        assert '<a href="/about">About</a>' in page
        assert f'<a href="{PROJECT_URL}" target="_blank" rel="noopener">GitHub ↗</a>' in page
        assert f"© {FIRST_YEAR}" in page
        assert f"v{__version__}" in page


def test_commit_only_on_the_about_page(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_COMMIT", "abc1234")
    db = str(tmp_path / "app.db")
    migrate(db)
    config = WebConfig(db_path=db, ipc_dir=str(tmp_path / "ipc"), trusted_hosts=("localhost",))
    client = create_app(config, configure_logging=False).test_client()

    index = client.get("/").get_data(as_text=True)
    about = client.get("/about").get_data(as_text=True)

    assert f"v{__version__}" in index
    assert "abc1234" not in index
    assert "<dt>Commit</dt><dd><code>abc1234</code></dd>" in about


def test_search_has_a_clear_button(env):
    client, _, _ = env

    html = client.get("/").get_data(as_text=True)

    assert re.search(r'<button type="button" class="search-clear" id="searchClear" hidden', html)


@pytest.fixture
def logs_client(tmp_path):
    db = str(tmp_path / "app.db")
    migrate(db)
    web_logs, worker_logs = tmp_path / "logs-web", tmp_path / "logs-worker"
    web_logs.mkdir()
    worker_logs.mkdir()
    (worker_logs / "worker.log").write_text(
        "2026-12-17T20:24:07Z INFO tlsight.worker event=cycle_finish checked=1\n"
        "2026-12-17T20:24:08Z ERROR tlsight.worker event=tick_failed\n"
    )
    (web_logs / "access.log").write_text(
        '2026-12-17T20:24:09Z INFO tlsight.access client=1.2.3.4 method=GET path="/" status=200\n'
    )
    config = WebConfig(
        db_path=db,
        ipc_dir=str(tmp_path / "ipc"),
        log=LogConfig(dir=str(web_logs)),
        worker_log_dir=str(worker_logs),
        trusted_hosts=("localhost",),
    )
    return create_app(config, configure_logging=False).test_client()


def test_logs_api_returns_the_worker_log_newest_first(logs_client):
    data = logs_client.get("/api/logs?source=worker").get_json()

    assert data["source"] == "worker"
    assert data["found"] is True
    assert [e["level"] for e in data["entries"]] == ["ERROR", "INFO"]


def test_logs_api_reads_the_access_log_and_reports_a_missing_file(logs_client):
    assert (
        logs_client.get("/api/logs?source=access")
        .get_json()["entries"][0]["message"]
        .startswith("client=1.2.3.4")
    )
    assert logs_client.get("/api/logs?source=web").get_json() == {
        "source": "web",
        "found": False,
        "entries": [],
    }


@pytest.mark.parametrize(
    "query", ["source=../../etc/passwd", "source=app.log", "limit=0", "limit=2001"]
)
def test_logs_api_rejects_other_sources_and_limits(logs_client, query):
    r = logs_client.get(f"/api/logs?{query}")

    assert r.status_code == 400


def test_logs_page_and_link(logs_client):
    page = logs_client.get("/logs")
    index = logs_client.get("/").get_data(as_text=True)

    assert page.status_code == 200
    html = page.get_data(as_text=True)
    assert re.search(r"<script(?![^>]*\bsrc=)", html) is None
    assert 'src="/static/logs.js"' in html
    assert '<a class="btn btn-outline btn-sm" href="/logs">Logs</a>' in index
    assert logs_client.get("/api/logs", headers={"Host": "evil.test"}).status_code == 400


def test_favicon_ico(env):
    client, _, _ = env

    with client.get("/favicon.ico") as r:  # a file response: close it
        assert r.status_code == 200
        assert r.mimetype == "image/svg+xml"


def test_about_requires_trusted_host(env):
    client, _, _ = env

    assert client.get("/about", headers={"Host": "evil.test"}).status_code == 400


def test_footer_copyright_years_grow(env, monkeypatch):
    client, _, _ = env
    monkeypatch.setattr(app_module, "utc_now", lambda: datetime(FIRST_YEAR + 2, 1, 1, tzinfo=UTC))

    html = client.get("/about").get_data(as_text=True)

    en_dash = chr(0x2013)
    assert f"© {FIRST_YEAR}{en_dash}{FIRST_YEAR + 2} stepaahip" in html


@pytest.mark.parametrize(
    ("value", "shown", "metric"), [(1, "on", 1), (0, "off", 0), (None, "unknown", None)]
)
def test_email_alerts_state_on_about_and_metrics(env, value, shown, metric):
    client, db, _ = env
    with connect_rw(db) as conn:
        store.record_start(
            conn, "2026-12-10T00:00:00Z", "0.2.0-dev", None, None if value is None else bool(value)
        )

    about = client.get("/about").get_data(as_text=True)
    text = client.get("/metrics").get_data(as_text=True)

    assert re.search(rf'<dd id="emailAlerts">{shown}', about)
    assert ("Please set <code>SMTP_*</code>" in about) == (value == 0)
    assert ('switch them on in <a href="/settings">Settings</a>' in about) == (value == 0)
    if metric is None:
        assert "tlsight_email_alerts_enabled" not in text
    else:
        assert f"tlsight_email_alerts_enabled {metric}" in text


# -- settings page ---------------------------------------------------------------------


def _publish_settings(db, overrides, env=None):
    from tlsight.common.config import load_worker_config
    from tlsight.worker import settings

    env = {"SMTP_HOST": "smtp.example.test", **(env or {})}
    env |= {"SMTP_FROM": "m@example.test", "ALERT_TO": "a@example.test", "EMAIL_ALERTS": "on"}
    config = settings.build(env, overrides)
    description = settings.describe(env, load_worker_config(env), config, overrides)
    with connect_rw(db) as conn:
        store.record_settings(conn, settings.to_json(description), config.email_alerts)


def test_settings_page_shows_values_sources_and_smtp(env):
    client, db, _ = env
    _publish_settings(
        db,
        {"CHECK_INTERVAL_SECONDS": "5400", "THEME": "dark", "CHECK_RETENTION_DAYS": "30"},
        env={"CHECK_RETENTION_DAYS": "90"},
    )

    r = client.get("/settings")

    assert r.status_code == 200
    html = r.get_data(as_text=True)
    assert re.search(r"<script(?![^>]*\bsrc=)", html) is None
    assert " style=" not in html
    assert '<html lang="en" data-theme="dark">' in html
    # 5400 s are shown as 1.5 hours
    assert re.search(r'id="set-CHECK_INTERVAL_SECONDS"[^>]*value="1.5"', html)
    # Reset only where .env has the variable; otherwise it would fall back to nothing
    assert 'data-key="CHECK_RETENTION_DAYS">Reset to .env</button>' in html
    assert "In <code>.env</code>: 90." in html
    assert 'data-key="CHECK_INTERVAL_SECONDS">Reset' not in html
    assert 'data-key="THEME">Reset' not in html
    assert 'class="source source-env">from .env</span>' in html
    assert '<option value="dark" selected>dark</option>' in html
    assert "<dt>Host</dt><dd>smtp.example.test</dd>" in html
    assert "<dt>TLS</dt><dd>starttls</dd>" in html
    assert '<dd id="emailState">on</dd>' in html
    assert 'id="testEmailBtn"' in html
    # only the command that sets it, never a password value
    text = html.lower().replace("password with <code>docker compose run --rm smtp-password", "")
    assert "password" not in text


def test_settings_page_before_worker_reports(env):
    client, _, _ = env

    html = client.get("/settings").get_data(as_text=True)

    assert 'id="notReported"' in html
    assert 'id="settingsForm"' not in html
    assert '<html lang="en" data-theme="system">' in html


def test_settings_page_shows_startup_error(env):
    client, db, _ = env
    with connect_rw(db) as conn:
        store.record_settings(
            conn,
            json.dumps({"values": {}, "smtp": {}, "email_alerts": "on", "error": "SMTP_FROM: <x>"}),
            True,
        )

    html = client.get("/settings").get_data(as_text=True)

    assert 'id="settingsError"' in html
    assert "SMTP_FROM: &lt;x&gt;" in html  # escaped


def test_theme_is_on_every_page(env):
    client, db, _ = env
    _publish_settings(db, {"THEME": "light"})
    add(db, "a.test")

    for url in ("/", "/about", "/settings", "/endpoints/1"):
        html = client.get(url).get_data(as_text=True)
        assert '<html lang="en" data-theme="light">' in html, url
    assert 'href="/settings" id="settingsLink"' in client.get("/").get_data(as_text=True)


def test_settings_end_to_end(env, tmp_path):
    """Page → request file → worker applies and publishes → page shows the new value."""
    client, db, ipc_dir = env
    from tlsight.common.config import load_worker_config

    worker_env = {"DB_PATH": db, "IPC_DIR": str(ipc_dir)}
    worker = Worker(load_worker_config(worker_env), env=worker_env)
    processor = RequestProcessor(worker)

    request_id = client.post(
        "/api/settings", json={"values": {"CHECK_RETENTION_DAYS": "30"}}, headers=H
    ).json["request_id"]
    processor.process()

    result = client.get(f"/api/requests/{request_id}").json
    assert (result["status"], result["data"]) == ("ok", {"changed": ["CHECK_RETENTION_DAYS"]})
    html = client.get("/settings").get_data(as_text=True)
    assert re.search(r'id="set-CHECK_RETENTION_DAYS"[^>]*value="30"', html)
    assert 'id="emailNow">Email alerts are off: switched off above</div>' in html
    assert 'id="smtpNotConfigured"' in html
    assert 'id="smtpFacts"' not in html


def test_settings_page_has_logging_and_error_places(env):
    client, db, _ = env
    _publish_settings(db, {"LOG_LEVEL": "WARNING"})

    html = client.get("/settings").get_data(as_text=True)

    assert "<h2>Logging</h2>" in html
    assert '<option value="WARNING" selected>WARNING</option>' in html
    # errors show under each field and next to Save, not only in the banner at the top
    assert 'id="err-SMTP_FROM"' in html
    assert 'id="err-LOG_LEVEL"' in html
    assert 'id="saveError"' in html
    assert 'id="testEmailResult"' in html
    assert re.search(r'id="set-ALERT_TO"[^>]*data-kind="emails"', html)


def test_web_applies_the_published_log_level(env):
    from tlsight.web.loglevel import CHECK_EVERY_SECONDS, LogLevelSync

    _, db, _ = env
    root = logging.getLogger()
    before = root.level
    now = [100.0]
    sync = LogLevelSync(db, clock=lambda: now[0])
    try:
        root.setLevel(logging.INFO)
        sync.maybe_apply()  # nothing published yet: the environment level stays
        assert root.level == logging.INFO

        _publish_settings(db, {"LOG_LEVEL": "DEBUG"})
        sync.maybe_apply()  # checked a moment ago
        assert root.level == logging.INFO
        now[0] += CHECK_EVERY_SECONDS
        sync.maybe_apply()
        assert root.level == logging.DEBUG
    finally:
        root.setLevel(before)


def test_log_level_sync_ignores_a_missing_database(tmp_path):
    from tlsight.web.loglevel import LogLevelSync

    root = logging.getLogger()
    before = root.level
    LogLevelSync(str(tmp_path / "missing.db")).maybe_apply()
    assert root.level == before


def test_index_has_selection_bulk_actions_and_no_subject_column(env):
    client, _, _ = env

    html = client.get("/").get_data(as_text=True)

    for element in (
        "selectAll",
        "bulkBar",
        "bulkCheck",
        "bulkEnable",
        "bulkDisable",
        "bulkDelete",
        "checkAllBtn",
    ):
        assert f'id="{element}"' in html
    assert "<th>Subject</th>" not in html
    assert "<th>Issuer</th>" in html


def test_endpoints_api_has_a_short_issuer(env):
    client, db, _ = env
    endpoint_id = add(db, "a.test")
    insert_check(db, endpoint_id, issuer="CN=R11,O=Let's Encrypt,C=US")

    [ep] = client.get("/api/endpoints").json["endpoints"]

    assert ep["issuer_short"] == "Let's Encrypt R11"
    assert ep["issuer"] == "CN=R11,O=Let's Encrypt,C=US"


def test_test_email_button_is_disabled_while_email_alerts_are_off(env):
    client, db, _ = env
    _publish_settings(db, {"EMAIL_ALERTS": "off"})

    html = client.get("/settings").get_data(as_text=True)

    assert '<button type="button" class="btn btn-outline" id="testEmailBtn" disabled>' in html
    assert "Not available: email alerts are off: switched off above." in html

    _publish_settings(db, {})
    html = client.get("/settings").get_data(as_text=True)
    assert 'id="testEmailBtn">Send test email' in html


def test_index_counts_stay_in_the_selection_bar(env):
    client, _, _ = env

    html = client.get("/").get_data(as_text=True)

    # the bar is always there: endpoints and selected count; actions appear with a selection
    assert '<div class="bulk-bar" id="bulkBar">' in html
    bar = html[html.index('id="bulkBar"') : html.index('id="bulkWorking"')]
    assert 'id="statusText"' in bar
    assert "Selected: 0" in bar
    assert 'id="bulkCheck" hidden' in bar
    assert '<div class="muted small header-stats" id="workerText"></div>' in html


def test_settings_page_without_smtp_password_shows_email_off(env, tmp_path):
    client, db, _ = env
    _publish_settings(
        db,
        {},
        env={"SMTP_USER": "me@example.test", "SMTP_PASSWORD_FILE": str(tmp_path / "none")},
    )

    html = client.get("/settings").get_data(as_text=True)

    # the switch stays "on", but the page says email is off and why
    assert '<option value="on" selected>on</option>' in html
    assert 'class="small email-now email-off" id="emailNow">Email alerts are off: SMTP_USER' in html
    assert '<dd id="smtpPassword">not set</dd>' in html
    assert 'id="testEmailBtn" disabled' in html

    (tmp_path / "pw").write_text("secret")
    _publish_settings(
        db,
        {},
        env={"SMTP_USER": "me@example.test", "SMTP_PASSWORD_FILE": str(tmp_path / "pw")},
    )
    html = client.get("/settings").get_data(as_text=True)
    assert '<dd id="smtpPassword">set</dd>' in html
    assert 'id="emailNow">Email alerts are on</div>' in html


def test_worker_status_has_the_next_cycle_time(env):
    """Last cycle end (or the worker start, if later) plus the current interval, as the loop
    computes it; None while a cycle runs or before the worker has published its settings."""
    client, db, _ = env

    assert client.get("/api/endpoints").json["worker"]["next_cycle_at"] is None  # no settings

    _publish_settings(db, {"CHECK_INTERVAL_SECONDS": "3600"})
    with connect_rw(db) as conn:
        store.record_cycle(conn, "2026-12-10T05:00:00Z", None, None)
    assert client.get("/api/endpoints").json["worker"]["next_cycle_at"] is None  # running

    with connect_rw(db) as conn:
        store.record_cycle(conn, "2026-12-10T05:00:00Z", "2026-12-10T05:10:00Z", 3)
    assert client.get("/api/endpoints").json["worker"]["next_cycle_at"] == "2026-12-10T06:10:00Z"

    with connect_rw(db) as conn:  # restarted after the cycle: the wait starts again
        store.record_start(conn, "2026-12-10T05:30:00Z", "0.2.0-dev", None)
    assert client.get("/api/endpoints").json["worker"]["next_cycle_at"] == "2026-12-10T06:30:00Z"
