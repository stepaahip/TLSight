"""Legacy web API: endpoint creation and duplicate detection (no network)."""

import pytest


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("LOG_DIR", str(tmp_path / "logs"))
    import app.db

    monkeypatch.setattr(app.db, "DB_PATH", str(tmp_path / "app.db"))
    import app.main

    flask_app = app.main.create_app()
    yield flask_app.test_client()
    for handler in list(flask_app.logger.handlers):
        handler.close()
        flask_app.logger.removeHandler(handler)


def test_create_returns_id(client):
    r = client.post("/api/endpoints", json={"host": "example.test", "port": 443})

    assert r.status_code == 201
    assert isinstance(r.json["id"], int)


@pytest.mark.parametrize("host", ["example.test", "EXAMPLE.test", " example.test. "])
def test_duplicate_is_rejected(client, host):
    first = client.post("/api/endpoints", json={"host": "example.test", "port": 443}).json

    r = client.post("/api/endpoints", json={"host": host, "port": 443})

    assert r.status_code == 409
    assert r.json["existing_id"] == first["id"]
    assert r.json["error"] == "example.test:443 is already monitored"
    assert len(client.get("/api/endpoints").json["endpoints"]) == 1


def test_duplicate_with_connect_ip(client):
    client.post("/api/endpoints", json={"host": "example.test", "connect_ip": "192.0.2.1"})

    r = client.post("/api/endpoints", json={"host": "example.test", "connect_ip": "192.0.2.1"})

    assert r.status_code == 409
    assert r.json["error"] == "example.test:443 via 192.0.2.1 is already monitored"


@pytest.mark.parametrize(
    "other",
    [
        {"host": "example.test", "port": 8443},
        {"host": "example.test", "port": 443, "connect_ip": "192.0.2.1"},
        {"host": "www.example.test", "port": 443},
    ],
)
def test_different_port_ip_or_host_is_allowed(client, other):
    client.post("/api/endpoints", json={"host": "example.test", "port": 443})

    assert client.post("/api/endpoints", json=other).status_code == 201


def test_host_is_normalized(client):
    client.post("/api/endpoints", json={"host": " Example.TEST. ", "port": 443})

    assert client.get("/api/endpoints").json["endpoints"][0]["host"] == "example.test"
