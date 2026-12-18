"""Log viewer: the newest entries of the worker, web and access logs.

web reads its own log volume and the worker's log volume, both mounted read-only (architecture,
"Logging"). The files are written by `tlsight.common.logs` in one format,
`<time> <LEVEL> <logger> <message>`; lines that do not start like that (a traceback) belong to
the entry above them. Only the tail of the current file is read, plus the previous rotated file
when the current one is short, so a request costs at most a few MiB of reading.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass

LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")
DEFAULT_LIMIT = 500
MAX_LIMIT = 2000
MAX_READ_BYTES = 2 * 1024 * 1024  # per file
MAX_MESSAGE_CHARS = 4000

_ENTRY = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ) (" + "|".join(LEVELS) + r") (\S+) ?(.*)$")


@dataclass(frozen=True, slots=True)
class Source:
    directory: str
    file_name: str


def sources(web_log_dir: str, worker_log_dir: str) -> dict[str, Source]:
    """The log files the viewer may read, by name. Nothing else is ever opened."""
    return {
        "worker": Source(worker_log_dir, "worker.log"),
        "web": Source(web_log_dir, "app.log"),
        "access": Source(web_log_dir, "access.log"),
    }


def _tail(path: str, max_bytes: int) -> list[str]:
    """The last lines of a file, at most max_bytes; the first partial line is dropped."""
    with open(path, "rb") as f:
        size = f.seek(0, os.SEEK_END)
        start = max(0, size - max_bytes)
        f.seek(start)
        data = f.read()
    lines = data.decode("utf-8", errors="replace").splitlines()
    return lines[1:] if start > 0 and lines else lines


def _entries(lines: list[str]) -> list[dict[str, str]]:
    """Entries in file order; continuation lines are added to the entry above them, and lines
    before the first entry (the end of an entry cut by the tail) are dropped."""
    entries: list[dict[str, str]] = []
    for line in lines:
        match = _ENTRY.match(line)
        if match:
            time, level, logger, message = match.groups()
            entries.append({"time": time, "level": level, "logger": logger, "message": message})
        elif entries and line.strip():
            entries[-1]["message"] += "\n" + line
    for entry in entries:
        if len(entry["message"]) > MAX_MESSAGE_CHARS:
            entry["message"] = entry["message"][:MAX_MESSAGE_CHARS] + " …"
    return entries


def read(source: Source, limit: int = DEFAULT_LIMIT) -> dict[str, object]:
    """The newest `limit` entries, newest first. `found` is False when there is no log file
    yet (a fresh volume)."""
    path = os.path.join(source.directory, source.file_name)
    try:
        lines = _tail(path, MAX_READ_BYTES)
    except FileNotFoundError:
        return {"found": False, "entries": []}
    entries = _entries(lines)
    if len(entries) < limit:
        try:
            older = _entries(_tail(path + ".1", MAX_READ_BYTES))
        except FileNotFoundError:
            older = []
        entries = older + entries
    newest = entries[-limit:]
    newest.reverse()
    return {"found": True, "entries": newest}
