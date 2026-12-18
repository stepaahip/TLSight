"""Isolation probe, run inside the web or worker container by scripts/rc-checks.sh.

Reads its role ("web" or "worker") from argv and tries what the container must not be able to
do. Standard library only: the images have nothing else. Prints PASS/FAIL lines and exits 1 if
any check fails.
"""

import os
import socket
import sqlite3
import sys

role = sys.argv[1]
failed = False


def check(name: str, ok: bool, detail: str = "") -> None:
    global failed
    failed |= not ok
    print(f"{'PASS' if ok else 'FAIL'}  {role}: {name}{f' ({detail})' if detail else ''}")


def refused(action) -> tuple[bool, str]:
    """True when the action raises OSError or sqlite3.Error, i.e. it is not possible."""
    try:
        action()
    except (OSError, sqlite3.Error) as exc:
        return True, type(exc).__name__
    return False, "it worked"


def status(field: str) -> str:
    with open("/proc/self/status") as f:
        return next(line.split()[1] for line in f if line.startswith(field + ":"))


def write_file(path: str) -> None:
    with open(path, "w") as f:
        f.write("x")


check("runs as UID 10001", os.getuid() == 10001, str(os.getuid()))
check("no capabilities", int(status("CapEff"), 16) == 0, status("CapEff"))
check("no-new-privileges", status("NoNewPrivs") == "1")
check("root filesystem is read-only", *refused(lambda: write_file("/usr/rc-probe")))
for sock in ("/var/run/docker.sock", "/run/docker.sock"):
    check(f"no {sock}", not os.path.exists(sock))

if role == "web":
    check(
        "no internet",
        *refused(lambda: socket.create_connection(("1.1.1.1", 443), timeout=3)),
    )
    has_db = os.path.isfile("/data/app.db")
    check("database is mounted", has_db)
    check(
        "data volume is read-only",
        has_db and refused(lambda: write_file("/data/rc-probe"))[0],
    )

    def write_db() -> None:
        with sqlite3.connect("file:/data/app.db?mode=rw", uri=True) as conn:
            conn.execute("CREATE TABLE rc_probe (x)")

    check("database cannot be written", has_db and refused(write_db)[0])
    check("no secrets mounted", not os.path.exists("/run/secrets"))
    has_worker_log = os.path.isdir("/logs-worker")
    check("worker log volume is mounted", has_worker_log)
    check(
        "worker log volume is read-only",
        has_worker_log and refused(lambda: write_file("/logs-worker/rc-probe"))[0],
    )
else:
    check(
        "cannot reach web",
        *refused(lambda: socket.create_connection(("web", 8000), timeout=3)),
    )

sys.exit(1 if failed else 0)
