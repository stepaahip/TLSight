"""Request-file protocol: shape validation, atomic files, results (architecture §5)."""

import json
import os
import re
import stat
import uuid
from datetime import timedelta

import pytest

from tests.conftest import NOW
from tlsight.common import ipc
from tlsight.common.clock import to_iso

RID = "0f8fad5b-d9cb-469f-a165-70867728950e"


@pytest.fixture
def ipc_dir(tmp_path):
    ipc.ensure_dirs(tmp_path)
    return tmp_path


def raw(**over):
    obj = {
        "v": 1,
        "id": RID,
        "action": "check_endpoint",
        "created_at": to_iso(NOW),
        "params": {"endpoint_id": 3},
    }
    obj.update(over)
    return json.dumps(obj).encode()


def validate(data, file_id=RID, now=NOW, ttl=60):
    return ipc.validate_request(data, file_id, now=now, ttl_seconds=ttl)


def test_valid_request():
    request = validate(raw())
    assert (request.id, request.action, request.params) == (
        RID,
        "check_endpoint",
        {"endpoint_id": 3},
    )


def test_optional_param_defaults_to_none():
    request = validate(raw(action="add_endpoint", params={"host": "a.test", "port": 443}))
    assert request.params == {"host": "a.test", "port": 443, "connect_ip": None, "ca_b64": None}


@pytest.mark.parametrize(
    ("data", "reason"),
    [
        (b"not json", "not valid UTF-8 JSON"),
        (b"\xff\xfe", "not valid UTF-8 JSON"),
        (b"[1]", "not a JSON object"),
        (b'{"v": 1, "v": 1}', "duplicate key"),
        (raw(v=float("nan")), "invalid JSON constant"),
        (raw(extra=1), "unknown keys: extra"),
        (json.dumps({"v": 1}).encode(), "missing keys"),
        (raw(v=2), "unsupported protocol version"),
        (raw(v=True), "unsupported protocol version"),
        (raw(id=str(uuid.uuid1())), "id is not a UUID4"),
        (raw(id=RID.upper()), "id is not a UUID4"),
        (raw(id="0f8fad5b-d9cb-469f-a165-70867728950f"), "does not match the file name"),
        (raw(action="drop_tables"), "unknown action"),
        (raw(action=["check_endpoint"]), "unknown action"),
        (raw(created_at="2026-12-07 12:00:00"), "created_at is not a UTC timestamp"),
        (raw(created_at=1765108800), "created_at is not a UTC timestamp"),
        (raw(created_at=to_iso(NOW + timedelta(seconds=30))), "in the future"),
        (raw(created_at=to_iso(NOW - timedelta(seconds=61))), "request expired"),
        (raw(params=[3]), "params must be an object"),
        (raw(params={"endpoint_id": 3, "x": 1}), "unknown params: x"),
        (raw(params={}), "missing param endpoint_id"),
        (raw(params={"endpoint_id": True}), "positive integer"),
        (raw(params={"endpoint_id": "3"}), "positive integer"),
        (raw(params={"endpoint_id": 3.0}), "positive integer"),
        (raw(params={"endpoint_id": 0}), "positive integer"),
        (raw(params={"endpoint_id": 2**63}), "positive integer"),
        (raw(action="update_endpoint", params={"endpoint_id": 1, "enabled": 1}), "true or false"),
        (raw(action="add_endpoint", params={"host": "a", "port": True}), "integer 1-65535"),
        (raw(action="add_endpoint", params={"host": "a", "port": 65536}), "integer 1-65535"),
        (raw(action="add_endpoint", params={"host": "a", "port": "443"}), "integer 1-65535"),
        (raw(action="add_endpoint", params={"host": "", "port": 443}), "non-empty string"),
        (raw(action="add_endpoint", params={"host": "a" * 256, "port": 443}), "non-empty string"),
        (raw(action="add_endpoint", params={"host": 1, "port": 443}), "non-empty string"),
        (
            raw(action="add_endpoint", params={"host": "a", "port": 443, "connect_ip": ""}),
            "IP address string",
        ),
        (
            raw(action="adhoc_check", params={"host": "a", "port": 443, "connect_ip": 1}),
            "IP address string",
        ),
        (raw(action="send_test_email", params={"to": "x@example.test"}), "unknown params: to"),
    ],
)
def test_rejections(data, reason):
    with pytest.raises(ipc.RequestRejected, match=reason):
        validate(data)


def test_ttl_boundary_is_accepted():
    validate(raw(created_at=to_iso(NOW - timedelta(seconds=60))))
    validate(raw(created_at=to_iso(NOW + timedelta(seconds=ipc.FUTURE_SKEW_SECONDS))))


# -- files -----------------------------------------------------------------------------------


def test_submit_writes_atomic_file_with_private_mode(ipc_dir):
    request_id = ipc.submit(ipc_dir, "check_endpoint", {"endpoint_id": 3}, now=NOW, max_pending=5)

    path = ipc.requests_dir(ipc_dir) / f"{request_id}.json"
    assert stat.S_IMODE(path.stat().st_mode) == 0o640
    assert list(ipc.requests_dir(ipc_dir).glob("*.tmp")) == []
    request = validate(ipc.read_limited(path), file_id=request_id)
    assert request.params == {"endpoint_id": 3}


def test_submit_omits_absent_optional_params(ipc_dir):
    request_id = ipc.submit(
        ipc_dir, "add_endpoint", {"host": "a.test", "port": 443}, now=NOW, max_pending=5
    )
    obj = json.loads((ipc.requests_dir(ipc_dir) / f"{request_id}.json").read_bytes())
    assert obj["params"] == {"host": "a.test", "port": 443}


def test_submit_validates_shape(ipc_dir):
    with pytest.raises(ipc.RequestRejected):
        ipc.submit(ipc_dir, "check_endpoint", {"endpoint_id": "1"}, now=NOW, max_pending=5)
    with pytest.raises(ipc.RequestRejected):
        ipc.submit(ipc_dir, "shell", {}, now=NOW, max_pending=5)


def test_submit_queue_full(ipc_dir):
    for _ in range(2):
        ipc.submit(ipc_dir, "send_test_email", {}, now=NOW, max_pending=2)
    with pytest.raises(ipc.QueueFull):
        ipc.submit(ipc_dir, "send_test_email", {}, now=NOW, max_pending=2)


def test_write_refuses_bad_id_and_large_message(ipc_dir):
    with pytest.raises(ValueError, match="UUID4"):
        ipc.write_json_atomic(ipc_dir, "../etc/passwd", {})
    with pytest.raises(ValueError, match="larger than"):
        ipc.write_json_atomic(ipc_dir, RID, {"x": "a" * ipc.MAX_FILE_BYTES})


def test_read_limited_refuses_large_file(tmp_path):
    path = tmp_path / "big.json"
    path.write_bytes(b" " * (ipc.MAX_FILE_BYTES + 1))
    with pytest.raises(ipc.RequestRejected, match="larger than"):
        ipc.read_limited(path)


def test_read_limited_refuses_symlink(tmp_path):
    target = tmp_path / "secret"
    target.write_text("x")
    link = tmp_path / "link.json"
    link.symlink_to(target)
    with pytest.raises(ipc.RequestRejected, match="cannot open"):
        ipc.read_limited(link)


def test_read_limited_refuses_fifo_and_directory(tmp_path):
    fifo = tmp_path / "fifo.json"
    os.mkfifo(fifo)
    with pytest.raises(ipc.RequestRejected, match="not a regular file"):
        ipc.read_limited(fifo)
    directory = tmp_path / "dir.json"
    directory.mkdir()
    with pytest.raises(ipc.RequestRejected, match="not a regular file"):
        ipc.read_limited(directory)


# -- results ---------------------------------------------------------------------------------


def test_result_round_trip_deletes_file(ipc_dir):
    assert ipc.take_result(ipc_dir, RID) is None
    ipc.write_result(ipc_dir, RID, "check_endpoint", "ok", now=NOW, data={"check_id": 7})

    result = ipc.take_result(ipc_dir, RID)

    assert result == {
        "v": 1,
        "id": RID,
        "action": "check_endpoint",
        "status": "ok",
        "finished_at": to_iso(NOW),
        "data": {"check_id": 7},
        "error": None,
    }
    assert ipc.take_result(ipc_dir, RID) is None


def test_take_result_refuses_bad_id(ipc_dir):
    with pytest.raises(ValueError, match="UUID4"):
        ipc.take_result(ipc_dir, "../requests/x")


def test_take_result_malformed_file_is_deleted(ipc_dir):
    path = ipc.results_dir(ipc_dir) / f"{RID}.json"
    path.write_text('{"id": "x"}')
    with pytest.raises(ipc.RequestRejected, match="malformed"):
        ipc.take_result(ipc_dir, RID)
    assert not path.exists()


def test_write_result_refuses_unknown_status(ipc_dir):
    with pytest.raises(ValueError, match="unknown status"):
        ipc.write_result(ipc_dir, RID, None, "maybe", now=NOW)


# -- import_endpoints ------------------------------------------------------------------------


def test_import_rows_validated_like_add():
    rows = [
        {"host": "a.test", "port": 443},
        {"host": "b.test", "port": 8443, "connect_ip": "1.2.3.4"},
    ]

    checked = ipc.validate_params("import_endpoints", {"rows": rows})

    assert checked["rows"] == [
        {"host": "a.test", "port": 443, "connect_ip": None},
        {"host": "b.test", "port": 8443, "connect_ip": "1.2.3.4"},
    ]


@pytest.mark.parametrize(
    ("rows", "reason"),
    [
        ([], "list of 1-20"),
        ([{"host": "a.test", "port": 443}] * 21, "list of 1-20"),
        ({"host": "a.test"}, "list of 1-20"),
        (["a.test"], "rows[0] must be an object"),
        ([{"host": "a.test"}], "rows[0]: port is required"),
        ([{"port": 443}], "rows[0]: host is required"),
        ([{"host": "a.test", "port": True}], "rows[0].port must be an integer"),
        ([{"host": "a.test", "port": 443, "x": 1}], "rows[0]: unknown keys: x"),
        ([{"host": "", "port": 443}], "rows[0].host must be a non-empty"),
        ([{"host": "a.test", "port": 443, "connect_ip": 5}], "rows[0].connect_ip must be"),
    ],
)
def test_import_rows_rejected(rows, reason):
    with pytest.raises(ipc.RequestRejected, match=re.escape(reason)):
        ipc.validate_params("import_endpoints", {"rows": rows})


def test_submit_refuses_request_over_4_kib(ipc_dir):
    rows = [{"host": "h" * 240 + f"{i:02}.test", "port": 443} for i in range(20)]

    with pytest.raises(ipc.RequestRejected, match="larger than 4096"):
        ipc.submit(ipc_dir, "import_endpoints", {"rows": rows}, now=NOW, max_pending=10)
    assert ipc.pending_count(ipc_dir) == 0


# -- set_settings (D52) ------------------------------------------------------------------------


def test_settings_shape_accepted():
    values = {"ALERT_TO": "a@example.test", "THEME": None}

    checked = ipc.validate_params("set_settings", {"values": values})

    assert checked == {"values": {"THEME": None, "ALERT_TO": "a@example.test"}}


@pytest.mark.parametrize(
    ("values", "reason"),
    [
        ({}, "values must be a non-empty object"),
        (["THEME"], "values must be a non-empty object"),
        ({"SMTP_HOST": "evil.test"}, "unknown settings: SMTP_HOST"),
        ({"SMTP_PASSWORD_FILE": "/etc/shadow"}, "unknown settings: SMTP_PASSWORD_FILE"),
        ({"DB_PATH": "/data/other.db"}, "unknown settings: DB_PATH"),
        ({"THEME": 1}, "values.THEME must be null or text"),
        ({"EMAIL_ALERTS": True}, "values.EMAIL_ALERTS must be null or text"),
        ({"THEME": "  "}, "values.THEME must be null or text"),
        ({"ALERT_TO": "a" * 1025}, "values.ALERT_TO must be null or text"),
        ({"SMTP_FROM": "a@b.test\nBcc: x@evil.test"}, "values.SMTP_FROM must be null or text"),
    ],
)
def test_settings_shape_rejected(values, reason):
    with pytest.raises(ipc.RequestRejected, match=re.escape(reason)):
        ipc.validate_params("set_settings", {"values": values})


# -- bulk actions (D53) ------------------------------------------------------------------------


def test_bulk_shape_accepted(ipc_dir):
    ids = list(range(1, ipc.MAX_BULK_IDS + 1))

    assert ipc.validate_params("check_endpoints", {"endpoint_ids": ids}) == {"endpoint_ids": ids}
    assert ipc.validate_params("check_all", {}) == {}
    checked = ipc.validate_params("update_endpoints", {"endpoint_ids": [3], "enabled": False})
    assert checked == {"endpoint_ids": [3], "enabled": False}
    # a full chunk of the largest ids still fits in one 4 KiB request file
    big = list(range(2**63 - ipc.MAX_BULK_IDS, 2**63))
    ipc.submit(ipc_dir, "delete_endpoints", {"endpoint_ids": big}, now=NOW, max_pending=10)
    assert ipc.pending_count(ipc_dir) == 1


@pytest.mark.parametrize(
    ("params", "reason"),
    [
        ({"endpoint_ids": []}, "endpoint_ids must be a list of 1-100 endpoint ids"),
        ({"endpoint_ids": 5}, "endpoint_ids must be a list of 1-100"),
        ({"endpoint_ids": list(range(1, 102))}, "endpoint_ids must be a list of 1-100"),
        ({"endpoint_ids": [1, "2"]}, "endpoint_ids[1] must be a positive integer"),
        ({"endpoint_ids": [True]}, "endpoint_ids[0] must be a positive integer"),
        ({"endpoint_ids": [0]}, "endpoint_ids[0] must be a positive integer"),
        ({"endpoint_ids": [1, 1]}, "endpoint_ids has duplicates"),
    ],
)
def test_bulk_shape_rejected(params, reason):
    with pytest.raises(ipc.RequestRejected, match=re.escape(reason)):
        ipc.validate_params("check_endpoints", params)
