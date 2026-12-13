"""Request-file protocol between web and worker (architecture §5).

Web writes `requests/<id>.json` and reads `results/<id>.json`; the worker does the opposite.
Files are written atomically (`.tmp`, fsync, rename) and readers ignore `*.tmp`.

This module is imported by web, so it holds no network, TLS or SMTP code. It checks the
*shape* of a request (keys, types, sizes, TTL); the worker applies the target policy on top.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import stat
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from tlsight.common.clock import from_iso, to_iso
from tlsight.common.config import MAX_SETTING_CHARS, SETTINGS_KEYS

PROTOCOL_VERSION = 1
MAX_FILE_BYTES = 4096
# Only the actions that may carry a custom CA file (D47) may be up to 32 KiB.
MAX_LARGE_FILE_BYTES = 32 * 1024
LARGE_ACTIONS = frozenset({"add_endpoint", "set_endpoint_ca"})
MAX_CA_B64_CHARS = 30000  # base64 of at most ~22 KiB of PEM or DER
_B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
FUTURE_SKEW_SECONDS = 5  # web and worker share the host clock; allow rounding only
UUID4_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
FILE_MODE = 0o640
DIR_MODE = 0o750

REQUEST_KEYS = frozenset({"v", "id", "action", "created_at", "params"})
RESULT_KEYS = frozenset({"v", "id", "action", "status", "finished_at", "data", "error"})

# Statuses in a result: ok; exists (add_endpoint duplicate, data has its id); not_found;
# denied (target policy, error has the reason); error (check/SMTP failure, safe text);
# rejected (the request itself was invalid).
STATUSES = frozenset({"ok", "exists", "not_found", "denied", "error", "rejected"})

MAX_HOST_CHARS = 255  # normalized hosts are at most 253; the worker checks the syntax
MAX_IP_CHARS = 45  # longest textual IPv6 (with an embedded IPv4)
MAX_IMPORT_ROWS = 20  # per import_endpoints request; the 4 KiB file cap still applies
MAX_BULK_IDS = 100  # per bulk request (D53); the UI sends larger selections in chunks


@dataclass(frozen=True, slots=True)
class _Param:
    # "endpoint_id" | "endpoint_ids" | "port" | "bool" | "host" | "ip" | "targets" | "b64"
    # | "settings"
    kind: str
    required: bool = True


_TARGET = {"host": _Param("host"), "port": _Param("port"), "connect_ip": _Param("ip", False)}
ACTIONS: dict[str, dict[str, _Param]] = {
    # ca_b64: optional custom CA set together with the new endpoint, before its first check.
    "add_endpoint": {**_TARGET, "ca_b64": _Param("b64", False)},
    "update_endpoint": {"endpoint_id": _Param("endpoint_id"), "enabled": _Param("bool")},
    # Change or remove (null) the connect IP; the endpoint keeps its id and history.
    "set_connect_ip": {"endpoint_id": _Param("endpoint_id"), "connect_ip": _Param("ip", False)},
    "delete_endpoint": {"endpoint_id": _Param("endpoint_id")},
    "check_endpoint": {"endpoint_id": _Param("endpoint_id")},
    "adhoc_check": _TARGET,
    # CSV import: rows are added without an immediate check; the worker checks new endpoints
    # in the background (roadmap D43). The UI sends a file in chunks that fit in 4 KiB.
    "import_endpoints": {"rows": _Param("targets")},
    # Custom CA per endpoint (D47): PEM or DER file as base64; the worker parses it.
    "set_endpoint_ca": {"endpoint_id": _Param("endpoint_id"), "data_b64": _Param("b64")},
    "clear_endpoint_ca": {"endpoint_id": _Param("endpoint_id")},
    "send_test_email": {},
    # Settings page (D52): {KEY: "value" | null}; null removes the override (.env applies).
    # Only the shape is checked here; the worker validates the values like the environment.
    "set_settings": {"values": _Param("settings")},
    # Bulk actions on the main page (D53). Checks are queued and run in the background;
    # check_all queues every enabled endpoint.
    "check_endpoints": {"endpoint_ids": _Param("endpoint_ids")},
    "check_all": {},
    "update_endpoints": {"endpoint_ids": _Param("endpoint_ids"), "enabled": _Param("bool")},
    "delete_endpoints": {"endpoint_ids": _Param("endpoint_ids")},
}


class RequestRejected(Exception):
    """The request is invalid; the reason is safe to log and to return."""


class QueueFull(Exception):
    """Web side: too many pending requests (answer 429)."""


@dataclass(frozen=True, slots=True)
class Request:
    id: str
    action: str
    created_at: datetime
    params: dict[str, Any]


def requests_dir(ipc_dir: str | Path) -> Path:
    return Path(ipc_dir) / "requests"


def results_dir(ipc_dir: str | Path) -> Path:
    return Path(ipc_dir) / "results"


def ensure_dirs(ipc_dir: str | Path) -> None:
    for directory in (requests_dir(ipc_dir), results_dir(ipc_dir)):
        directory.mkdir(mode=DIR_MODE, parents=True, exist_ok=True)


def is_request_id(value: object) -> bool:
    return isinstance(value, str) and UUID4_RE.fullmatch(value) is not None


# -- files ---------------------------------------------------------------------------------


def write_json_atomic(
    directory: Path, file_id: str, obj: dict[str, Any], *, max_bytes: int = MAX_FILE_BYTES
) -> Path:
    """Write `<directory>/<file_id>.json` atomically. `file_id` must be a UUID4."""
    if not is_request_id(file_id):
        raise ValueError("file id is not a UUID4")
    data = json.dumps(obj, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    if len(data) > max_bytes:
        raise ValueError(f"message is larger than {max_bytes} bytes")
    final = directory / f"{file_id}.json"
    tmp = directory / f"{file_id}.json.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, FILE_MODE)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, final)
    return final


def read_limited(path: Path, max_bytes: int = MAX_FILE_BYTES) -> bytes:
    """Read a regular file of at most `max_bytes` without following links."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise RequestRejected(f"cannot open file: {exc.strerror}") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise RequestRejected("not a regular file")
        if info.st_size > max_bytes:
            raise RequestRejected(f"file is larger than {max_bytes} bytes")
        data = os.read(fd, max_bytes + 1)
    finally:
        os.close(fd)
    if len(data) > max_bytes:
        raise RequestRejected(f"file is larger than {max_bytes} bytes")
    return data


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise RequestRejected(f"duplicate key {key!r}")
        result[key] = value
    return result


def _no_constants(name: str) -> None:
    raise RequestRejected(f"invalid JSON constant {name}")


def parse_json_object(data: bytes) -> dict[str, Any]:
    try:
        obj = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=_no_duplicates,
            parse_constant=_no_constants,
        )
    except UnicodeDecodeError, ValueError:
        raise RequestRejected("not valid UTF-8 JSON") from None
    if not isinstance(obj, dict):
        raise RequestRejected("not a JSON object")
    return obj


# -- requests ------------------------------------------------------------------------------


def _check_param(name: str, spec: _Param, value: Any) -> Any:
    match spec.kind:
        case "endpoint_id":
            if type(value) is not int or value < 1 or value > 2**63 - 1:
                raise RequestRejected(f"{name} must be a positive integer")
        case "endpoint_ids":
            if type(value) is not list or not 1 <= len(value) <= MAX_BULK_IDS:
                raise RequestRejected(f"{name} must be a list of 1-{MAX_BULK_IDS} endpoint ids")
            for i, item in enumerate(value):
                _check_param(f"{name}[{i}]", _Param("endpoint_id"), item)
            if len(set(value)) != len(value):
                raise RequestRejected(f"{name} has duplicates")
        case "port":
            if type(value) is not int or not 1 <= value <= 65535:
                raise RequestRejected(f"{name} must be an integer 1-65535")
        case "bool":
            if type(value) is not bool:
                raise RequestRejected(f"{name} must be true or false")
        case "host":
            if type(value) is not str or not value or len(value) > MAX_HOST_CHARS:
                raise RequestRejected(f"{name} must be a non-empty string up to 255 characters")
        case "ip":
            if value is None:
                return None
            if type(value) is not str or not value or len(value) > MAX_IP_CHARS:
                raise RequestRejected(f"{name} must be null or an IP address string")
        case "b64":
            if (
                type(value) is not str
                or not 4 <= len(value) <= MAX_CA_B64_CHARS
                or not _B64_RE.fullmatch(value)
            ):
                raise RequestRejected(f"{name} must be base64 of at most {MAX_CA_B64_CHARS} chars")
        case "targets":
            if type(value) is not list or not 1 <= len(value) <= MAX_IMPORT_ROWS:
                raise RequestRejected(f"{name} must be a list of 1-{MAX_IMPORT_ROWS} targets")
            return [_check_target(f"{name}[{i}]", row) for i, row in enumerate(value)]
        case "settings":
            return _check_settings(name, value)
    return value


def _check_settings(name: str, value: object) -> dict[str, str | None]:
    if type(value) is not dict or not value:
        raise RequestRejected(f"{name} must be a non-empty object")
    unknown = sorted(set(value) - set(SETTINGS_KEYS))
    if unknown:
        raise RequestRejected(f"{name}: unknown settings: {', '.join(unknown)[:200]}")
    for key, item in value.items():
        if item is None:
            continue
        if (
            type(item) is not str
            or not item.strip()
            or len(item) > MAX_SETTING_CHARS
            or not item.isprintable()
        ):
            raise RequestRejected(
                f"{name}.{key} must be null or text of 1-{MAX_SETTING_CHARS} printable characters"
            )
    return {key: value[key] for key in SETTINGS_KEYS if key in value}


def _check_target(name: str, row: object) -> dict[str, Any]:
    """One import row: exactly host, port and an optional connect_ip, like add_endpoint."""
    if type(row) is not dict:
        raise RequestRejected(f"{name} must be an object")
    unknown = sorted(set(row) - set(_TARGET))
    if unknown:
        raise RequestRejected(f"{name}: unknown keys: {', '.join(unknown)}")
    for key in ("host", "port"):
        if key not in row:
            raise RequestRejected(f"{name}: {key} is required")
    return {key: _check_param(f"{name}.{key}", spec, row.get(key)) for key, spec in _TARGET.items()}


def validate_params(action: str, params: object) -> dict[str, Any]:
    if action not in ACTIONS:
        raise RequestRejected("unknown action")
    if not isinstance(params, dict):
        raise RequestRejected("params must be an object")
    spec = ACTIONS[action]
    unknown = sorted(set(params) - set(spec))
    if unknown:
        raise RequestRejected(f"unknown params: {', '.join(unknown)}")
    checked: dict[str, Any] = {}
    for name, param in spec.items():
        if name not in params:
            if param.required:
                raise RequestRejected(f"missing param {name}")
            checked[name] = None
            continue
        checked[name] = _check_param(name, param, params[name])
    return checked


def validate_request(data: bytes, file_id: str, *, now: datetime, ttl_seconds: int) -> Request:
    """Validate a request file's bytes. Raises RequestRejected with a safe reason."""
    obj = parse_json_object(data)
    unknown = sorted(set(obj) - REQUEST_KEYS)
    if unknown:
        raise RequestRejected(f"unknown keys: {', '.join(unknown)}")
    missing = sorted(REQUEST_KEYS - set(obj))
    if missing:
        raise RequestRejected(f"missing keys: {', '.join(missing)}")
    if type(obj["v"]) is not int or obj["v"] != PROTOCOL_VERSION:
        raise RequestRejected("unsupported protocol version")
    if not is_request_id(obj["id"]) or obj["id"] != file_id:
        raise RequestRejected("id is not a UUID4 or does not match the file name")
    action = obj["action"]
    if not isinstance(action, str) or action not in ACTIONS:
        raise RequestRejected("unknown action")
    if len(data) > max_request_bytes(action):
        raise RequestRejected(f"file is larger than {max_request_bytes(action)} bytes")
    try:
        created_at = from_iso(obj["created_at"]) if isinstance(obj["created_at"], str) else None
    except ValueError:
        created_at = None
    if created_at is None:
        raise RequestRejected("created_at is not a UTC timestamp YYYY-MM-DDTHH:MM:SSZ")
    if created_at > now + timedelta(seconds=FUTURE_SKEW_SECONDS):
        raise RequestRejected("created_at is in the future")
    if created_at < now - timedelta(seconds=ttl_seconds):
        raise RequestRejected("request expired")
    params = validate_params(action, obj["params"])
    return Request(obj["id"], action, created_at, params)


def max_request_bytes(action: str) -> int:
    return MAX_LARGE_FILE_BYTES if action in LARGE_ACTIONS else MAX_FILE_BYTES


def pending_count(ipc_dir: str | Path) -> int:
    return sum(1 for _ in requests_dir(ipc_dir).glob("*.json"))


def submit(
    ipc_dir: str | Path, action: str, params: dict[str, Any], *, now: datetime, max_pending: int
) -> str:
    """Web side: validate the shape and write a request file. Returns the request id."""
    checked = validate_params(action, params)
    if pending_count(ipc_dir) >= max_pending:
        raise QueueFull("too many pending requests")
    request_id = str(uuid.uuid4())
    payload = {
        "v": PROTOCOL_VERSION,
        "id": request_id,
        "action": action,
        "created_at": to_iso(now),
        "params": {k: v for k, v in checked.items() if v is not None},
    }
    data = json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    limit = max_request_bytes(action)
    if len(data) > limit:
        raise RequestRejected(f"request is larger than {limit} bytes")
    write_json_atomic(requests_dir(ipc_dir), request_id, payload, max_bytes=limit)
    return request_id


# -- results -------------------------------------------------------------------------------


def write_result(
    ipc_dir: str | Path,
    request_id: str,
    action: str | None,
    status: str,
    *,
    now: datetime,
    data: dict[str, Any] | None = None,
    error: str | None = None,
) -> None:
    """Worker side."""
    if status not in STATUSES:
        raise ValueError(f"unknown status {status!r}")
    payload = {
        "v": PROTOCOL_VERSION,
        "id": request_id,
        "action": action,
        "status": status,
        "finished_at": to_iso(now),
        "data": data or {},
        "error": error,
    }
    write_json_atomic(results_dir(ipc_dir), request_id, payload)


def take_result(ipc_dir: str | Path, request_id: str) -> dict[str, Any] | None:
    """Web side: read and delete a result. None while it is not there yet.

    Raises ValueError for an id that is not a UUID4 (never builds a path from it) and
    RequestRejected for a malformed result file.
    """
    if not is_request_id(request_id):
        raise ValueError("request id is not a UUID4")
    path = results_dir(ipc_dir) / f"{request_id}.json"
    if not path.exists():
        return None
    try:
        obj = parse_json_object(read_limited(path))
    finally:
        with contextlib.suppress(FileNotFoundError):
            path.unlink()
    if set(obj) != RESULT_KEYS or obj["id"] != request_id or obj["status"] not in STATUSES:
        raise RequestRejected("malformed result file")
    return obj
