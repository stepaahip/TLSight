"""CSV export of endpoints in the import format (roadmap D43).

Format: `host;port;connect_ip` with a header line, UTF-8, `\r\n` line ends. The UI parses
imports itself (the browser reads the file); this module only writes. Cells that a
spreadsheet would run as a formula are prefixed with `'` (hosts and IPs never start with
these characters, the guard is defence in depth).
"""

from __future__ import annotations

import csv
import io
from collections.abc import Iterable

HEADER = ("host", "port", "connect_ip")
# Import limits, enforced by the UI (shown in its help text); every row is still validated
# by the worker like a manual add, and MAX_ENDPOINTS caps the total.
IMPORT_MAX_ROWS = 500
IMPORT_MAX_BYTES = 64 * 1024
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def _cell(value: str | int | None) -> str:
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(_FORMULA_START) else text


def export(rows: Iterable[tuple[str, int, str | None]]) -> str:
    out = io.StringIO()
    writer = csv.writer(out, delimiter=";", lineterminator="\r\n")
    writer.writerow(HEADER)
    for host, port, connect_ip in rows:
        writer.writerow((_cell(host), _cell(port), _cell(connect_ip)))
    return out.getvalue()
