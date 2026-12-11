"""Phase 5 web: endpoint page, details API, history paging, certificate downloads."""

import base64
import dataclasses
import io
import re
import zipfile
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from ssl_monitor.common.db import connect_rw
from ssl_monitor.worker import store
from ssl_monitor.worker.checker import CheckResult, Trust
from ssl_monitor.worker.x509 import chain_certs, parse_leaf
from tests.conftest import make_cert
from tests.unit.test_service import add
from tests.unit.test_web import (  # noqa: F401 - env is a fixture
    H,
    env,
    pending_requests,
)

NOW = datetime.now(UTC)


@pytest.fixture(scope="module")
def chain():
    root_key = ec.generate_private_key(ec.SECP256R1())
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    root = make_cert(cn="Root", key=root_key, ca=True, san_dns=(), serial=1)
    leaf = make_cert(
        cn="a.test",
        key=leaf_key,
        issuer_cn="Root",
        issuer_key=root_key,
        san_dns=("a.test",),
        not_before=NOW - timedelta(days=1),
        not_after=NOW + timedelta(days=40),
        serial=7,
    )
    return leaf, root


def result(chain, trust="trusted"):
    leaf, root = chain
    presented = chain_certs((leaf,))
    verified = chain_certs((leaf, root)) if trust == "trusted" else ()
    reason = None if trust == "trusted" else "unable to get local issuer certificate"
    return CheckResult(
        True,
        None,
        "192.0.2.5",
        12,
        parse_leaf(leaf),
        ("192.0.2.5",),
        leaf_der=leaf,
        presented_chain=presented,
        trust=Trust(trust, reason, verified),
    )


def seed(db, chain, n=1, host="a.test"):
    endpoint_id = add(db, host)
    ids = []
    with connect_rw(db) as conn:
        for i in range(n):
            r = result(chain, "trusted" if i % 2 == 0 else "untrusted")
            ids.append(
                store.insert_check(
                    conn, endpoint_id, f"2026-12-11T00:{i // 60:02}:{i % 60:02}Z", "scheduled", r
                )
            )
    return endpoint_id, ids


def test_list_has_trust_and_worker_heartbeat_age(env, chain):  # noqa: F811
    client, db, _ = env
    seed(db, chain, n=2)  # latest is untrusted

    data = client.get("/api/endpoints").json

    [ep] = data["endpoints"]
    assert (ep["trust_status"], ep["trust_reason"]) == (
        "untrusted",
        "unable to get local issuer certificate",
    )
    assert isinstance(data["worker"]["heartbeat_age_seconds"], int)


def test_endpoint_page(env, chain):  # noqa: F811
    client, db, _ = env
    endpoint_id, _ = seed(db, chain)

    r = client.get(f"/endpoints/{endpoint_id}")

    assert r.status_code == 200
    html = r.get_data(as_text=True)
    assert f'data-endpoint-id="{endpoint_id}"' in html
    assert re.search(r"<script(?![^>]*\bsrc=)", html) is None
    assert client.get("/endpoints/999").status_code == 404


def test_endpoint_detail_latest_and_by_id(env, chain):  # noqa: F811
    client, db, _ = env
    endpoint_id, ids = seed(db, chain, n=2)

    latest = client.get(f"/api/endpoints/{endpoint_id}").json
    first = client.get(f"/api/endpoints/{endpoint_id}?check={ids[0]}").json

    assert latest["endpoint"]["latest_check_id"] == ids[1]
    assert latest["check"]["trust_status"] == "untrusted"
    assert latest["check"]["chains"]["verified"] == []
    check = first["check"]
    assert check["trust_status"] == "trusted"
    assert check["days_left"] in (39, 40)
    assert check["details"]["serial_decimal"] == "7"
    assert [c["position"] for c in check["chains"]["verified"]] == [0, 1]
    assert check["resolved_ips"] == ["192.0.2.5"]


def test_endpoint_detail_errors(env, chain):  # noqa: F811
    client, db, _ = env
    endpoint_id, _ = seed(db, chain)
    _, other_checks = seed(db, chain, host="b.test")

    assert client.get("/api/endpoints/999").status_code == 404
    # A check of another endpoint is not shown under this one.
    r = client.get(f"/api/endpoints/{endpoint_id}?check={other_checks[0]}")
    assert r.status_code == 404
    never = add(db, "c.test")
    assert client.get(f"/api/endpoints/{never}").json["check"] is None


def test_history_paging(env, chain):  # noqa: F811
    client, db, _ = env
    endpoint_id, ids = seed(db, chain, n=5)

    page1 = client.get(f"/api/endpoints/{endpoint_id}/checks?limit=2").json
    page2 = client.get(
        f"/api/endpoints/{endpoint_id}/checks?limit=2&before={page1['checks'][-1]['id']}"
    ).json
    page3 = client.get(
        f"/api/endpoints/{endpoint_id}/checks?limit=2&before={page2['checks'][-1]['id']}"
    ).json

    assert [c["id"] for c in page1["checks"]] == [ids[4], ids[3]]
    assert [c["id"] for c in page2["checks"]] == [ids[2], ids[1]]
    assert [c["id"] for c in page3["checks"]] == [ids[0]]
    assert (page1["more"], page2["more"], page3["more"]) == (True, True, False)
    assert client.get(f"/api/endpoints/{endpoint_id}/checks?limit=0").status_code == 400
    assert client.get(f"/api/endpoints/{endpoint_id}/checks?limit=201").status_code == 400
    assert client.get("/api/endpoints/999/checks").status_code == 404


def test_certificate_downloads(env, chain):  # noqa: F811
    client, db, _ = env
    leaf_der, root_der = chain
    endpoint_id, [check_id] = seed(db, chain)
    leaf_fp = parse_leaf(leaf_der).fingerprint_sha256
    root_fp = parse_leaf(root_der).fingerprint_sha256
    base = f"/endpoints/{endpoint_id}/checks/{check_id}"

    with client.get(f"{base}/certs/{leaf_fp}.cer") as r:
        assert r.status_code == 200
        assert r.data == leaf_der
        assert f'filename="a.test-leaf-{leaf_fp[:8]}.cer"' in r.headers["Content-Disposition"]
    with client.get(f"{base}/certs/{root_fp}.pem") as r:
        text = r.get_data(as_text=True)
        assert text.startswith("-----BEGIN CERTIFICATE-----\n")
        assert all(len(line) <= 64 for line in text.splitlines())
        body = "".join(text.splitlines()[1:-1])
        assert base64.b64decode(body) == root_der
        assert f"a.test-ca1-{root_fp[:8]}.pem" in r.headers["Content-Disposition"]

    with client.get(f"{base}/chain/verified.pem") as r:
        assert r.get_data(as_text=True).count("BEGIN CERTIFICATE") == 2
    with client.get(f"{base}/chain/verified.p7b") as r:
        assert r.status_code == 200
        assert r.mimetype == "application/x-pkcs7-certificates"
    with client.get(f"{base}/chain/verified.zip") as r:
        names = sorted(zipfile.ZipFile(io.BytesIO(r.data)).namelist())
    assert names == sorted(
        [
            f"a.test-leaf-{leaf_fp[:8]}.pem",
            f"a.test-leaf-{leaf_fp[:8]}.cer",
            f"a.test-ca1-{root_fp[:8]}.pem",
            f"a.test-ca1-{root_fp[:8]}.cer",
            "a.test-verified-fullchain.pem",
            "a.test-verified.p7b",
        ]
    )


def test_downloads_are_scoped_and_validated(env, chain):  # noqa: F811
    client, db, _ = env
    leaf_fp = parse_leaf(chain[0]).fingerprint_sha256
    endpoint_id, [check_id] = seed(db, chain)
    other_id, [other_check] = seed(db, chain, host="b.test")

    for url in [
        f"/endpoints/{endpoint_id}/checks/{other_check}/certs/{leaf_fp}.pem",  # other endpoint
        f"/endpoints/{endpoint_id}/checks/{check_id}/certs/{leaf_fp.lower()}.pem",
        f"/endpoints/{endpoint_id}/checks/{check_id}/certs/{leaf_fp}.exe",
        f"/endpoints/{endpoint_id}/checks/{check_id}/certs/{'0' * 64}.pem",
        f"/endpoints/{endpoint_id}/checks/{check_id}/chain/other.pem",
        f"/endpoints/{endpoint_id}/checks/{check_id}/chain/verified.txt",
        f"/endpoints/999/checks/{check_id}/chain/verified.pem",
    ]:
        assert client.get(url).status_code == 404, url
    assert (
        client.get(f"/endpoints/{other_id}/checks/{other_check}/chain/presented.pem").status_code
        == 200
    )


# -- custom CA (roadmap D47) ---------------------------------------------------------------


def test_custom_ca_requests(env):  # noqa: F811
    client, _, ipc_dir = env
    data = base64.b64encode(b"x" * 20000).decode()  # larger than 4 KiB, allowed on this route

    r = client.post("/api/endpoints/3/ca", json={"data_b64": data}, headers=H)
    assert r.status_code == 202, r.json
    r = client.delete("/api/endpoints/3/ca", headers=H)
    assert r.status_code == 202, r.json

    reqs = pending_requests(ipc_dir)
    assert sorted((q["action"], q["params"]["endpoint_id"]) for q in reqs) == [
        ("clear_endpoint_ca", 3),
        ("set_endpoint_ca", 3),
    ]
    [setreq] = [q for q in reqs if q["action"] == "set_endpoint_ca"]
    assert setreq["params"]["data_b64"] == data


def test_custom_ca_request_validation(env):  # noqa: F811
    client, _, ipc_dir = env

    assert client.post("/api/endpoints/3/ca", json={"data_b64": "x"}).status_code == 403
    r = client.post("/api/endpoints/3/ca", json={"data_b64": "AA==", "x": 1}, headers=H)
    assert r.status_code == 400
    r = client.post("/api/endpoints/3/ca", json={"data_b64": "not base64!"}, headers=H)
    assert r.status_code == 400
    big = base64.b64encode(b"x" * 40000).decode()
    assert client.post("/api/endpoints/3/ca", json={"data_b64": big}, headers=H).status_code == 413
    # Routes without a CA file keep the 4 KiB limit.
    r = client.post("/api/endpoints/import", json={"rows": ["a" * 5000]}, headers=H)
    assert r.status_code == 413
    assert pending_requests(ipc_dir) == []


def test_custom_ca_in_list_detail_and_download(env, chain):  # noqa: F811
    client, db, _ = env
    _, root = chain
    endpoint_id = add(db, "a.test")
    other_id = add(db, "b.test")
    [ca] = chain_certs((root,))
    r = result(chain)
    r = dataclasses.replace(r, trust=dataclasses.replace(r.trust, custom_ca=True))
    with connect_rw(db) as conn:
        store.set_endpoint_cas(conn, endpoint_id, (ca,), "2026-12-11T00:00:00Z")
        store.insert_check(conn, endpoint_id, "2026-12-11T00:00:01Z", "manual", r)

    eps = {e["id"]: e for e in client.get("/api/endpoints").json["endpoints"]}
    assert eps[endpoint_id]["trust_custom_ca"] is True
    assert eps[other_id]["trust_custom_ca"] is False

    detail = client.get(f"/api/endpoints/{endpoint_id}").json
    assert detail["check"]["details"]["trust"]["custom_ca"] is True
    [item] = detail["endpoint"]["custom_ca"]
    assert item["fingerprint_sha256"] == ca.fingerprint_sha256
    assert "Root" in item["subject"]
    assert "der" not in item
    assert client.get(f"/api/endpoints/{other_id}").json["endpoint"]["custom_ca"] == []

    fp = ca.fingerprint_sha256
    r = client.get(f"/endpoints/{endpoint_id}/ca/{fp}.pem")
    assert r.status_code == 200
    assert r.data.startswith(b"-----BEGIN CERTIFICATE-----")
    assert "attachment" in r.headers["Content-Disposition"]
    assert client.get(f"/endpoints/{other_id}/ca/{fp}.pem").status_code == 404
    assert client.get(f"/endpoints/999/ca/{fp}.pem").status_code == 404
    assert client.get(f"/endpoints/{endpoint_id}/ca/{fp[:-1]}g.pem").status_code == 404


def test_add_with_custom_ca_and_connect_ip_requests(env):  # noqa: F811
    client, _, ipc_dir = env
    data = base64.b64encode(b"x" * 20000).decode()

    r = client.post("/api/endpoints", json={"host": " a.test ", "ca_b64": data}, headers=H)
    assert r.status_code == 202, r.json
    r = client.patch("/api/endpoints/3", json={"connect_ip": " 1.1.1.1 "}, headers=H)
    assert r.status_code == 202, r.json
    r = client.patch("/api/endpoints/4", json={"connect_ip": ""}, headers=H)
    assert r.status_code == 202, r.json

    reqs = {
        q["action"] + str(q["params"].get("endpoint_id", "")): q["params"]
        for q in pending_requests(ipc_dir)
    }
    assert reqs["add_endpoint"] == {"host": "a.test", "port": 443, "ca_b64": data}
    assert reqs["set_connect_ip3"] == {"endpoint_id": 3, "connect_ip": "1.1.1.1"}
    assert reqs["set_connect_ip4"] == {"endpoint_id": 4}  # removed: resolved by DNS again

    r = client.patch("/api/endpoints/3", json={"connect_ip": "1.1.1.1", "enabled": True}, headers=H)
    assert r.status_code == 400
    r = client.post("/api/endpoints", json={"host": "a.test", "ca_b64": 5}, headers=H)
    assert r.status_code == 400
    big = base64.b64encode(b"x" * 40000).decode()
    assert (
        client.post("/api/endpoints", json={"host": "a.test", "ca_b64": big}, headers=H).status_code
        == 413
    )
