"""`set-smtp-password`: store the SMTP password in the worker's secret volume (roadmap D55).

Run as a one-off container (`docker compose run --rm smtp-password`) that mounts the volume
read-write; the worker mounts it read-only. The password is read without echo from a terminal
(asked twice), or from stdin when it is piped, and written atomically with mode 0400 for
UID 10001. It is never printed or logged.
"""

from __future__ import annotations

import contextlib
import getpass
import os
import sys
from pathlib import Path
from typing import TextIO

MAX_PASSWORD_CHARS = 1024


class SecretError(Exception):
    """The password cannot be stored; the message is safe to print."""


def read_password(stdin: TextIO | None = None) -> str:
    stdin = stdin or sys.stdin
    if stdin.isatty():
        first = getpass.getpass("SMTP password: ")
        if getpass.getpass("Repeat it: ") != first:
            raise SecretError("the two entries differ; nothing was changed")
        password = first
    else:
        password = stdin.read(MAX_PASSWORD_CHARS + 2).removesuffix("\n").removesuffix("\r")
    if not password.strip():
        raise SecretError("empty password; nothing was changed (use --remove to delete it)")
    if len(password) > MAX_PASSWORD_CHARS or "\n" in password or not password.isprintable():
        raise SecretError(
            f"the password must be one line of at most {MAX_PASSWORD_CHARS} characters"
        )
    return password


def write_password(path: str, password: str) -> None:
    target = Path(path)
    tmp = target.with_name(f".{target.name}.tmp")
    with contextlib.suppress(FileNotFoundError):
        tmp.unlink()
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
        try:
            os.write(fd, password.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, target)
    except OSError as exc:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise SecretError(f"cannot write {path} ({exc.strerror})") from None


def remove_password(path: str) -> bool:
    try:
        os.unlink(path)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise SecretError(f"cannot remove {path} ({exc.strerror})") from None
    return True


def command(path: str, *, remove: bool, stdin: TextIO | None = None) -> int:
    """Prints to stdout/stderr only (no log files in a one-off container)."""
    try:
        if remove:
            removed = remove_password(path)
            print(f"SMTP password {'removed' if removed else 'was not set'} ({path})")
        else:
            write_password(path, read_password(stdin))
            print(f"SMTP password saved to {path}; apply it: docker compose up -d worker")
    except SecretError as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 1
    return 0
