"""Worker request processing on a real DB and IPC directory, with fake checker and sender."""

import json
import logging
import os
import time
from dataclasses import replace

import pytest

from tests.unit.test_service import SMTP, FakeChecker, FakeSender, add, rows
from tlsight.common import ipc
from tlsight.common.clock import to_iso, utc_now
from tlsight.common.config import WorkerConfig
from tlsight.common.db import connect_ro
from tlsight.worker.migrate import migrate
from tlsight.worker.requests import MAX_SAN_ITEMS, RequestProcessor, summarize
from tlsight.worker.service import Worker

RID = "0f8fad5b-d9cb-469f-a165-70867728950e"


@pytest.fixture
def setup(tmp_path):
    db = str(tmp_path / "app.db")
    migrate(db)
    config = WorkerConfig(
        db_path=db, ipc_dir=str(tmp_path / "ipc"), smtp=SMTP, email_alerts_switch=True
    )
    worker = Worker(config, check=FakeChecker(), send=FakeSender())
    return RequestProcessor(worker), db, tmp_path / "ipc"


def call(processor, action, params=None):
    config = processor.config
    request_id = ipc.submit(config.ipc_dir, action, params or {}, now=utc_now(), max_pending=100)
    processor.process()
    result = ipc.take_result(config.ipc_dir, request_id)
    assert result is not None
    return result


def write_raw(ipc_dir, name, data):
    path = ipc.requests_dir(ipc_dir) / name
    path.write_bytes(data)
    return path


def raw_request(**over):
    obj = {
        "v": 1,
        "id": RID,
        "action": "check_endpoint",
        "created_at": to_iso(utc_now()),
        "params": {"endpoint_id": 1},
    }
    obj.update(over)
    return json.dumps(obj).encode()


# -- actions ---------------------------------------------------------------------------------


def test_add_endpoint_stores_and_checks_at_once(setup):
    processor, db, _ = setup

    result = call(processor, "add_endpoint", {"host": "Example.TEST.", "port": 443})

    assert result["status"] == "ok"
    assert result["error"] is None
    endpoint_id, check_id = result["data"]["endpoint_id"], result["data"]["check_id"]
    assert rows(db, "SELECT id, host, port, connect_ip, enabled FROM endpoints") == [
        (endpoint_id, "example.test", 443, None, 1)
    ]
    assert rows(db, "SELECT id, trigger FROM checks") == [(check_id, "manual")]


def test_add_duplicate_returns_existing_id(setup):
    processor, db, _ = setup
    first = call(processor, "add_endpoint", {"host": "a.test", "port": 443})

    again = call(processor, "add_endpoint", {"host": "A.test.", "port": 443})

    assert again["status"] == "exists"
    assert again["data"] == {"endpoint_id": first["data"]["endpoint_id"]}
    assert rows(db, "SELECT count(*) FROM endpoints") == [(1,)]
    # Same host with a different connect IP is a different endpoint (D26).
    other = call(
        processor, "add_endpoint", {"host": "a.test", "port": 443, "connect_ip": "8.8.8.8"}
    )
    assert other["status"] == "ok"


@pytest.mark.parametrize(
    ("params", "reason"),
    [
        ({"host": "a.test", "port": 22}, "port 22 is not allowed"),
        ({"host": "bad_host", "port": 443}, "not a valid hostname"),
        ({"host": "127.0.0.1", "port": 443}, "host 127.0.0.1 is loopback"),
        ({"host": "a.test", "port": 443, "connect_ip": "10.0.0.1"}, "connect_ip 10.0.0.1 is"),
        ({"host": "a.test", "port": 443, "connect_ip": "not-ip"}, "not an IP address"),
        ({"host": "a.test", "port": 443, "connect_ip": "::ffff:127.0.0.1"}, "loopback"),
    ],
)
def test_add_denied_by_policy(setup, params, reason):
    processor, db, _ = setup

    result = call(processor, "add_endpoint", params)

    assert result["status"] == "denied"
    assert reason in result["error"]
    assert rows(db, "SELECT count(*) FROM endpoints") == [(0,)]
    assert processor.worker.check.calls == []


def test_allowed_private_network(setup):
    import ipaddress

    processor, db, _ = setup
    processor.worker.policy = replace(
        processor.worker.policy,
        allowed_private_networks=(ipaddress.ip_network("10.29.0.0/16"),),
    )

    result = call(
        processor, "add_endpoint", {"host": "a.test", "port": 443, "connect_ip": "10.29.1.5"}
    )

    assert result["status"] == "ok"
    assert rows(db, "SELECT connect_ip FROM endpoints") == [("10.29.1.5",)]


def test_import_adds_rows_without_checking(setup):
    processor, db, _ = setup
    call(processor, "add_endpoint", {"host": "old.test", "port": 443})
    processor.worker.check.calls.clear()
    rows_in = [
        {"host": "New.test.", "port": 443},
        {"host": "old.test", "port": 443},
        {"host": "new.test", "port": 443},  # duplicate inside the file
        {"host": "a.test", "port": 22},
        {"host": "b.test", "port": 443, "connect_ip": "1.1.1.1"},
        {"host": "bad_host", "port": 443},
    ]

    result = call(processor, "import_endpoints", {"rows": rows_in})

    assert result["status"] == "ok"
    data = result["data"]
    assert len(data["added"]) == 2
    assert data["exists"] == 2
    assert [f["index"] for f in data["failed"]] == [3, 5]
    assert "port 22 is not allowed" in data["failed"][0]["error"]
    assert processor.worker.check.calls == []  # checked later, in the background
    assert rows(db, "SELECT host, connect_ip FROM endpoints ORDER BY id") == [
        ("old.test", None),
        ("new.test", None),
        ("b.test", "1.1.1.1"),
    ]

    # The worker loop then checks them one by one.
    assert processor.worker.check_unchecked() is True
    assert processor.worker.check_unchecked() is True
    assert processor.worker.check_unchecked() is False
    assert processor.worker.check.calls == ["new.test", "b.test"]


def test_import_result_with_20_failed_rows_fits_in_a_result_file(setup):
    processor, _, _ = setup
    rows_in = [{"host": "x" * 150 + f"-{i}.test", "port": 22} for i in range(20)]

    result = call(processor, "import_endpoints", {"rows": rows_in})

    assert result["status"] == "ok"
    assert len(result["data"]["failed"]) == 20
    assert all(len(f["error"]) <= 100 for f in result["data"]["failed"])


def test_endpoint_limit(setup):
    processor, db, _ = setup
    processor.config = replace(processor.config, max_endpoints=2)
    processor.worker.config = processor.config
    call(processor, "add_endpoint", {"host": "a.test", "port": 443})

    result = call(
        processor,
        "import_endpoints",
        {"rows": [{"host": "b.test", "port": 443}, {"host": "c.test", "port": 443}]},
    )
    again = call(processor, "add_endpoint", {"host": "a.test", "port": 443})
    over = call(processor, "add_endpoint", {"host": "d.test", "port": 443})

    assert len(result["data"]["added"]) == 1
    assert "endpoint limit reached (2" in result["data"]["failed"][0]["error"]
    assert again["status"] == "exists"  # a duplicate is still reported as such
    assert over["status"] == "denied"
    assert rows(db, "SELECT count(*) FROM endpoints") == [(2,)]


def test_custom_ca_set_and_clear(setup):
    import base64

    from tests.conftest import make_cert
    from tlsight.common.db import connect_rw as rw

    processor, db, _ = setup
    endpoint_id = call(processor, "add_endpoint", {"host": "a.test", "port": 443})["data"][
        "endpoint_id"
    ]
    ca = make_cert(cn="Internal CA", ca=True, san_dns=())
    data_b64 = base64.b64encode(ca).decode()

    result = call(processor, "set_endpoint_ca", {"endpoint_id": endpoint_id, "data_b64": data_b64})

    assert result["status"] == "ok"
    assert result["data"]["certificates"] == 1
    assert processor.worker.check.cadata == ca  # checked at once, with the custom CA only
    assert rows(db, "SELECT subject FROM endpoint_cas") == [("O=Test Org,CN=Internal CA",)]

    cleared = call(processor, "clear_endpoint_ca", {"endpoint_id": endpoint_id})
    assert cleared["status"] == "ok"
    assert processor.worker.check.cadata is None
    assert rows(db, "SELECT count(*) FROM endpoint_cas") == [(0,)]

    # Deleting the endpoint removes its CA too.
    call(processor, "set_endpoint_ca", {"endpoint_id": endpoint_id, "data_b64": data_b64})
    with rw(db) as conn:
        conn.execute("DELETE FROM endpoints")
    assert rows(db, "SELECT count(*) FROM endpoint_cas") == [(0,)]


def test_custom_ca_rejected(setup):
    processor, db, _ = setup
    call(processor, "add_endpoint", {"host": "a.test", "port": 443})

    result = call(processor, "set_endpoint_ca", {"endpoint_id": 1, "data_b64": "bm9wZQ=="})

    assert result["status"] == "rejected"
    assert "not a usable CA certificate" in result["error"]
    assert rows(db, "SELECT count(*) FROM endpoint_cas") == [(0,)]
    with pytest.raises(ipc.RequestRejected, match="must be base64"):
        call(processor, "set_endpoint_ca", {"endpoint_id": 1, "data_b64": "!!!!"})


def test_custom_ca_unknown_endpoint(setup):
    import base64

    from tests.conftest import make_cert

    processor, _, _ = setup
    data_b64 = base64.b64encode(make_cert(cn="CA", ca=True, san_dns=())).decode()

    result = call(processor, "set_endpoint_ca", {"endpoint_id": 9, "data_b64": data_b64})

    assert result["status"] == "not_found"


def test_add_with_custom_ca_checks_with_it_at_once(setup):
    import base64

    from cryptography.hazmat.primitives.asymmetric import ec

    from tests.conftest import make_cert

    processor, db, _ = setup
    ca = make_cert(cn="Internal CA", ca=True, san_dns=())
    ca_b64 = base64.b64encode(ca).decode()

    result = call(processor, "add_endpoint", {"host": "a.test", "port": 443, "ca_b64": ca_b64})

    assert result["status"] == "ok"
    assert processor.worker.check.cadata == ca  # the first check already uses the custom CA
    assert rows(db, "SELECT endpoint_id, subject FROM endpoint_cas") == [
        (result["data"]["endpoint_id"], "O=Test Org,CN=Internal CA")
    ]

    # A duplicate keeps its CA; a bad CA adds nothing.
    other = base64.b64encode(make_cert(cn="Other CA", ca=True, san_dns=())).decode()
    again = call(processor, "add_endpoint", {"host": "a.test", "port": 443, "ca_b64": other})
    assert again["status"] == "exists"
    assert rows(db, "SELECT subject FROM endpoint_cas") == [("O=Test Org,CN=Internal CA",)]
    issuer_key = ec.generate_private_key(ec.SECP256R1())
    leaf = base64.b64encode(make_cert(cn="b.test", issuer_cn="X", issuer_key=issuer_key)).decode()
    bad = call(processor, "add_endpoint", {"host": "b.test", "port": 443, "ca_b64": leaf})
    assert bad["status"] == "rejected"
    assert "neither a CA certificate nor self-signed" in bad["error"]
    assert rows(db, "SELECT host FROM endpoints") == [("a.test",)]


def test_set_connect_ip(setup):
    processor, db, _ = setup
    endpoint_id = call(
        processor, "add_endpoint", {"host": "a.test", "port": 443, "connect_ip": "8.8.8.8"}
    )["data"]["endpoint_id"]
    call(processor, "add_endpoint", {"host": "a.test", "port": 443, "connect_ip": "8.8.4.4"})

    result = call(
        processor, "set_connect_ip", {"endpoint_id": endpoint_id, "connect_ip": "1.1.1.1"}
    )

    assert result["status"] == "ok"
    assert result["data"]["connect_ip"] == "1.1.1.1"
    assert result["data"]["check_id"] is not None
    assert rows(db, "SELECT connect_ip FROM endpoints WHERE id = 1") == [("1.1.1.1",)]
    assert processor.worker.check.connect_ip == "1.1.1.1"  # checked at once, new address

    taken = call(processor, "set_connect_ip", {"endpoint_id": endpoint_id, "connect_ip": "8.8.4.4"})
    assert (taken["status"], taken["data"]) == ("exists", {"endpoint_id": 2})
    denied = call(
        processor, "set_connect_ip", {"endpoint_id": endpoint_id, "connect_ip": "10.0.0.1"}
    )
    assert denied["status"] == "denied"
    assert rows(db, "SELECT connect_ip FROM endpoints WHERE id = 1") == [("1.1.1.1",)]

    removed = call(processor, "set_connect_ip", {"endpoint_id": endpoint_id})
    assert removed["status"] == "ok"
    assert rows(db, "SELECT id, connect_ip FROM endpoints ORDER BY id") == [
        (1, None),
        (2, "8.8.4.4"),
    ]
    missing = call(processor, "set_connect_ip", {"endpoint_id": 99, "connect_ip": "1.1.1.1"})
    assert missing["status"] == "not_found"


def test_update_enabled(setup):
    processor, db, _ = setup
    endpoint_id = add(db, "a.test")

    result = call(processor, "update_endpoint", {"endpoint_id": endpoint_id, "enabled": False})

    assert result["status"] == "ok"
    assert rows(db, "SELECT enabled FROM endpoints") == [(0,)]
    call(processor, "update_endpoint", {"endpoint_id": endpoint_id, "enabled": True})
    assert rows(db, "SELECT enabled FROM endpoints") == [(1,)]


def test_delete_cascades(setup):
    processor, db, _ = setup
    endpoint_id = add(db, "a.test")
    processor.worker.check.days = 10
    processor.worker.run_cycle()
    assert rows(db, "SELECT count(*) FROM alerts_sent") == [(1,)]

    result = call(processor, "delete_endpoint", {"endpoint_id": endpoint_id})

    assert result["status"] == "ok"
    for table in ("endpoints", "checks", "alert_state", "alerts_sent"):
        assert rows(db, f"SELECT count(*) FROM {table}") == [(0,)]  # noqa: S608 - constant table names in a test


@pytest.mark.parametrize(
    ("action", "params"),
    [
        ("update_endpoint", {"endpoint_id": 99, "enabled": False}),
        ("delete_endpoint", {"endpoint_id": 99}),
        ("check_endpoint", {"endpoint_id": 99}),
    ],
)
def test_not_found(setup, action, params):
    processor, _, _ = setup

    result = call(processor, action, params)

    assert result["status"] == "not_found"
    assert result["error"] == "endpoint 99 not found"


def test_check_endpoint(setup):
    processor, db, _ = setup
    endpoint_id = add(db, "a.test")

    result = call(processor, "check_endpoint", {"endpoint_id": endpoint_id})

    assert result["status"] == "ok"
    assert rows(db, "SELECT id, trigger FROM checks") == [(result["data"]["check_id"], "manual")]


def test_adhoc_check_is_not_stored(setup):
    processor, db, _ = setup

    result = call(processor, "adhoc_check", {"host": "B.test", "port": 8443})

    data = result["data"]
    assert result["status"] == "ok"
    assert (data["host"], data["port"], data["connect_ip"], data["ok"]) == (
        "b.test",
        8443,
        None,
        True,
    )
    assert data["days_left"] == 90
    assert data["not_after_utc"].endswith("Z")
    assert rows(db, "SELECT count(*) FROM checks") == [(0,)]
    assert rows(db, "SELECT count(*) FROM endpoints") == [(0,)]


def test_adhoc_check_failure_and_denial(setup):
    processor, _, _ = setup
    processor.worker.check.fail = True

    failed = call(processor, "adhoc_check", {"host": "b.test", "port": 443})
    denied = call(processor, "adhoc_check", {"host": "b.test", "port": 25})

    assert failed["status"] == "ok"
    assert (failed["data"]["ok"], failed["data"]["error"]) == (False, "Connection timed out")
    assert failed["data"]["days_left"] is None
    assert denied["status"] == "denied"


def test_summary_fits_in_a_result_file():
    from datetime import timedelta

    from tests.conftest import make_cert
    from tlsight.worker.checker import CheckResult
    from tlsight.worker.x509 import parse_leaf

    now = utc_now()
    sans = tuple(f"host{i}.{'x' * 50}.test" for i in range(200))
    leaf = parse_leaf(
        make_cert(cn="c" * 60, san_dns=sans, not_before=now, not_after=now + timedelta(days=5))
    )
    summary = summarize(CheckResult(True, None, "192.0.2.1", 3, leaf))

    assert len(summary["san_dns"]) == MAX_SAN_ITEMS
    assert summary["san_dns_count"] == 200
    encoded = json.dumps({"data": summary, "error": "e" * 256})
    assert len(encoded) < ipc.MAX_FILE_BYTES


def test_send_test_email(setup):
    processor, _, _ = setup

    ok = call(processor, "send_test_email")
    processor.worker.send.error = "SMTP authentication failed (535)"
    failed = call(processor, "send_test_email")

    assert ok["status"] == "ok"
    assert ok["data"] == {"recipients": ["a@example.test"]}
    assert processor.worker.send.sent == ["[TLSight] Test email"]
    assert (failed["status"], failed["error"]) == ("error", "SMTP authentication failed (535)")


def test_test_email_is_refused_while_email_alerts_are_off(setup):
    processor, _, _ = setup
    processor.worker.reconfigure(replace(processor.config, email_alerts_switch=False))

    result = call(processor, "send_test_email")

    assert (result["status"], result["error"]) == (
        "denied",
        "email alerts are off (EMAIL_ALERTS=off); switch them on first",
    )
    assert processor.worker.send.sent == []


def test_internal_error_becomes_error_result(setup, caplog):
    processor, db, _ = setup
    endpoint_id = add(db, "a.test")

    def boom(*_args):
        raise RuntimeError("bug")

    processor.worker.check = boom
    with caplog.at_level(logging.ERROR):
        result = call(processor, "check_endpoint", {"endpoint_id": endpoint_id})

    assert (result["status"], result["error"]) == ("error", "internal error, see the worker log")
    assert "event=request_failed" in caplog.text


# -- rejections and housekeeping -------------------------------------------------------------


def test_invalid_request_gets_rejected_result(setup, caplog):
    processor, _, ipc_dir = setup
    write_raw(ipc_dir, f"{RID}.json", raw_request(params={"endpoint_id": True}))

    with caplog.at_level(logging.WARNING):
        assert processor.process() == 1

    result = ipc.take_result(ipc_dir, RID)
    assert (result["status"], result["action"]) == ("rejected", None)
    assert "positive integer" in result["error"]
    assert list(ipc.requests_dir(ipc_dir).iterdir()) == []
    assert "event=request_rejected" in caplog.text


def test_expired_request_is_rejected(setup):
    processor, _, ipc_dir = setup
    old = to_iso(utc_now().replace(year=2020))
    write_raw(ipc_dir, f"{RID}.json", raw_request(created_at=old))

    processor.process()

    assert ipc.take_result(ipc_dir, RID)["error"] == "request expired"


def test_oversized_request_is_rejected(setup):
    processor, _, ipc_dir = setup
    # Valid JSON padded over 4 KiB: refused for every action without a CA file (D47).
    write_raw(ipc_dir, f"{RID}.json", raw_request() + b" " * 5000)

    processor.process()

    assert ipc.take_result(ipc_dir, RID)["error"] == "file is larger than 4096 bytes"
    assert list(ipc.requests_dir(ipc_dir).iterdir()) == []

    write_raw(ipc_dir, f"{RID}.json", b" " * 40000)
    processor.process()
    assert ipc.take_result(ipc_dir, RID)["error"] == "file is larger than 32768 bytes"


def test_symlink_request_is_rejected_and_target_untouched(setup, tmp_path):
    processor, _, ipc_dir = setup
    target = tmp_path / "outside.json"
    target.write_bytes(raw_request())
    (ipc.requests_dir(ipc_dir) / f"{RID}.json").symlink_to(target)

    processor.process()

    assert ipc.take_result(ipc_dir, RID)["status"] == "rejected"
    assert target.exists()
    assert list(ipc.requests_dir(ipc_dir).iterdir()) == []


def test_bad_names_are_dropped_without_result(setup):
    processor, _, ipc_dir = setup
    write_raw(ipc_dir, "not-a-uuid.json", raw_request())
    write_raw(ipc_dir, "notes.txt", b"x")
    (ipc.requests_dir(ipc_dir) / "sub").mkdir()

    processor.process()

    assert list(ipc.requests_dir(ipc_dir).iterdir()) == []
    assert list(ipc.results_dir(ipc_dir).iterdir()) == []


def test_tmp_files_ignored_until_stale(setup):
    processor, _, ipc_dir = setup
    tmp = write_raw(ipc_dir, f"{RID}.json.tmp", raw_request())

    assert processor.process() == 0
    assert tmp.exists()

    old = time.time() - processor.config.request_ttl_seconds - 1
    os.utime(tmp, (old, old))
    processor.process()
    assert not tmp.exists()


def test_stale_results_are_deleted(setup):
    processor, _, ipc_dir = setup
    ipc.write_result(ipc_dir, RID, None, "ok", now=utc_now())
    path = ipc.results_dir(ipc_dir) / f"{RID}.json"

    processor.process()
    assert path.exists()

    old = time.time() - processor.config.result_ttl_seconds - 1
    os.utime(path, (old, old))
    processor.process()
    assert not path.exists()


def test_queue_limit_drops_newest_extra_files(setup):
    processor, db, ipc_dir = setup
    processor.config = replace(processor.config, max_pending_requests=2)
    add(db, "a.test")
    ids = []
    for i in range(3):
        request_id = ipc.submit(
            ipc_dir, "check_endpoint", {"endpoint_id": 1}, now=utc_now(), max_pending=10
        )
        stamp = time.time() - 10 + i
        os.utime(ipc.requests_dir(ipc_dir) / f"{request_id}.json", (stamp, stamp))
        ids.append(request_id)

    assert processor.process() == 2

    statuses = [ipc.take_result(ipc_dir, i)["status"] for i in ids]
    assert statuses == ["ok", "ok", "rejected"]
    assert rows(db, "SELECT count(*) FROM checks") == [(2,)]


def test_stop_leaves_requests_queued(setup):
    processor, _, ipc_dir = setup
    ipc.submit(ipc_dir, "send_test_email", {}, now=utc_now(), max_pending=10)
    processor.stop.set()

    assert processor.process() == 0
    assert len(list(ipc.requests_dir(ipc_dir).glob("*.json"))) == 1


def test_dirs_created_private(setup):
    _, _, ipc_dir = setup
    for name in ("requests", "results"):
        assert oct((ipc_dir / name).stat().st_mode & 0o777) == oct(ipc.DIR_MODE)


def test_requests_answered_between_endpoints_of_a_cycle(setup):
    processor, db, ipc_dir = setup
    add(db, "a.test")
    add(db, "b.test")
    request_id = ipc.submit(ipc_dir, "send_test_email", {}, now=utc_now(), max_pending=10)
    seen = []

    def between():
        seen.append(list(processor.worker.check.calls))
        processor.process()

    processor.worker.run_cycle(between=between)

    assert seen[0] == ["a.test"]  # answered after the first endpoint, before the second
    assert ipc.take_result(ipc_dir, request_id)["status"] == "ok"
    assert processor.worker.send.sent == ["[TLSight] Test email"]


def test_endpoint_disabled_during_cycle_is_skipped(setup):
    processor, db, _ = setup
    add(db, "a.test")
    second = add(db, "b.test")

    def between():
        call(processor, "update_endpoint", {"endpoint_id": second, "enabled": False})

    checked = processor.worker.run_cycle(between=between)

    assert checked == 1
    assert processor.worker.check.calls == ["a.test"]  # skipped before connecting
    with connect_ro(db) as conn:
        assert conn.execute("SELECT count(*) FROM checks").fetchone()[0] == 1


# -- bulk actions (D53) ----------------------------------------------------------------------


def test_check_endpoints_queues_and_runs_in_the_background(setup, caplog):
    processor, db, _ = setup
    caplog.set_level(logging.INFO, "tlsight.worker")
    a, b = add(db, "a.test"), add(db, "b.test")
    off = add(db, "off.test", enabled=False)

    result = call(processor, "check_endpoints", {"endpoint_ids": [b, a, off, 99]})

    assert result["status"] == "ok"
    assert result["data"] == {"endpoint_ids": [b, a], "queued": 2, "skipped": [off, 99]}
    assert rows(db, "SELECT count(*) FROM checks") == [(0,)]  # not checked in the request
    again = call(processor, "check_endpoints", {"endpoint_ids": [a]})
    assert again["data"]["queued"] == 0  # already waiting
    assert "event=checks_queued requested=4 queued=2 skipped=2 all=False" in caplog.text

    worker = processor.worker
    assert worker.check_queued() is True
    assert worker.check_queued() is True
    assert worker.check_queued() is False
    assert worker.check.calls == ["b.test", "a.test"]
    assert rows(db, "SELECT endpoint_id, trigger FROM checks ORDER BY id") == [
        (b, "manual"),
        (a, "manual"),
    ]


def test_check_all_queues_enabled_endpoints(setup):
    processor, db, _ = setup
    a, b = add(db, "a.test"), add(db, "b.test")
    add(db, "off.test", enabled=False)

    result = call(processor, "check_all")

    assert result["data"] == {"endpoint_ids": [a, b], "queued": 2, "skipped": []}
    assert list(processor.worker.check_queue) == [a, b]


def test_queued_check_skips_deleted_and_disabled(setup):
    processor, db, _ = setup
    a, b = add(db, "a.test"), add(db, "b.test")
    call(processor, "check_endpoints", {"endpoint_ids": [a, b]})
    call(processor, "delete_endpoints", {"endpoint_ids": [a]})
    call(processor, "update_endpoints", {"endpoint_ids": [b], "enabled": False})

    while processor.worker.check_queued():
        pass

    assert processor.worker.check.calls == []
    assert rows(db, "SELECT count(*) FROM checks") == [(0,)]


def test_update_and_delete_endpoints(setup):
    processor, db, _ = setup
    a, b, c = add(db, "a.test"), add(db, "b.test"), add(db, "c.test")

    result = call(processor, "update_endpoints", {"endpoint_ids": [a, b, 99], "enabled": False})

    assert result["data"] == {"updated": [a, b], "not_found": [99], "enabled": False}
    assert rows(db, "SELECT id, enabled FROM endpoints ORDER BY id") == [(a, 0), (b, 0), (c, 1)]

    result = call(processor, "delete_endpoints", {"endpoint_ids": [a, c, 99]})

    assert result["data"] == {"deleted": [a, c], "not_found": [99]}
    assert rows(db, "SELECT id FROM endpoints") == [(b,)]
