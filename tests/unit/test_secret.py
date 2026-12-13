"""`set-smtp-password` (roadmap D55): stores the password for the worker, never prints it."""

import io
import os
import stat

import pytest

from tlsight.common.config import SmtpConfig
from tlsight.worker import main as worker_main
from tlsight.worker import secret
from tlsight.worker.mailer import password_problem

PASSWORD = "s3cr3t pass#1"  # noqa: S105 - test value, not a real password


class Tty(io.StringIO):
    def isatty(self):
        return True


def test_piped_password_is_stored_with_mode_0400(tmp_path, capsys):
    path = tmp_path / "smtp_password"

    assert secret.command(str(path), remove=False, stdin=io.StringIO(PASSWORD + "\n")) == 0

    assert path.read_text() == PASSWORD  # the trailing newline of a file or echo is dropped
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o400
    out = capsys.readouterr()
    assert PASSWORD not in out.out + out.err
    assert "docker compose up -d worker" in out.out
    smtp = SmtpConfig(host="h", user="u", password_file=str(path))
    assert password_problem(smtp) is None


def test_replacing_a_read_only_password(tmp_path):
    path = tmp_path / "smtp_password"
    secret.write_password(str(path), "old")

    secret.write_password(str(path), "new")

    assert path.read_text() == "new"
    assert [p.name for p in tmp_path.iterdir()] == ["smtp_password"]  # no temporary file left


def test_terminal_asks_twice(monkeypatch, tmp_path):
    answers = iter([PASSWORD, PASSWORD])
    monkeypatch.setattr(secret.getpass, "getpass", lambda prompt: next(answers))
    path = tmp_path / "smtp_password"

    assert secret.command(str(path), remove=False, stdin=Tty()) == 0
    assert path.read_text() == PASSWORD


def test_terminal_entries_that_differ_change_nothing(monkeypatch, tmp_path, capsys):
    answers = iter(["one", "two"])
    monkeypatch.setattr(secret.getpass, "getpass", lambda prompt: next(answers))
    path = tmp_path / "smtp_password"

    assert secret.command(str(path), remove=False, stdin=Tty()) == 1
    assert not path.exists()
    assert "differ" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("text", "error"),
    [
        ("", "empty password"),
        ("  \n", "empty password"),
        ("a\nb\n", "one line"),
        ("x" * 1025, "one line"),
        ("a\tb", "one line"),
    ],
)
def test_unusable_input_changes_nothing(tmp_path, capsys, text, error):
    path = tmp_path / "smtp_password"
    secret.write_password(str(path), "kept")

    assert secret.command(str(path), remove=False, stdin=io.StringIO(text)) == 1

    assert path.read_text() == "kept"
    assert error in capsys.readouterr().err


def test_remove(tmp_path, capsys):
    path = tmp_path / "smtp_password"
    secret.write_password(str(path), "x")

    assert secret.command(str(path), remove=True) == 0
    assert not path.exists()
    assert secret.command(str(path), remove=True) == 0
    assert "was not set" in capsys.readouterr().out


def test_unwritable_directory_is_reported(tmp_path, capsys):
    directory = tmp_path / "ro"
    directory.mkdir(mode=0o500)
    try:
        status = secret.command(
            str(directory / "smtp_password"), remove=False, stdin=io.StringIO("x")
        )
    finally:
        directory.chmod(0o700)

    assert status == 1
    assert "cannot write" in capsys.readouterr().err


def test_worker_command_uses_the_configured_file(monkeypatch, tmp_path):
    path = tmp_path / "pw"
    monkeypatch.setenv("SMTP_PASSWORD_FILE", str(path))
    monkeypatch.setattr("sys.stdin", io.StringIO("from-stdin"))

    assert worker_main.main(["set-smtp-password"]) == 0
    assert path.read_text() == "from-stdin"
    assert worker_main.main(["set-smtp-password", "--remove"]) == 0
    assert not path.exists()
