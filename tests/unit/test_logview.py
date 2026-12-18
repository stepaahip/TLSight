from tlsight.web import logview

LINE = "2026-12-17T20:24:07Z {level} tlsight.worker event=n{n}"


def write(path, lines):
    path.write_text("".join(line + "\n" for line in lines), encoding="utf-8")


def source(tmp_path):
    return logview.Source(str(tmp_path), "worker.log")


def test_newest_first_with_fields(tmp_path):
    write(
        tmp_path / "worker.log", [LINE.format(level="INFO", n=1), LINE.format(level="ERROR", n=2)]
    )

    result = logview.read(source(tmp_path))

    assert result["found"] is True
    assert result["entries"] == [
        {
            "time": "2026-12-17T20:24:07Z",
            "level": "ERROR",
            "logger": "tlsight.worker",
            "message": "event=n2",
        },
        {
            "time": "2026-12-17T20:24:07Z",
            "level": "INFO",
            "logger": "tlsight.worker",
            "message": "event=n1",
        },
    ]


def test_traceback_lines_belong_to_their_entry(tmp_path):
    write(
        tmp_path / "worker.log",
        [
            "Traceback (most recent call last):",  # the end of an entry cut by the tail: dropped
            LINE.format(level="ERROR", n=1),
            "Traceback (most recent call last):",
            '  File "x.py", line 1, in <module>',
            "ValueError: boom",
            LINE.format(level="INFO", n=2),
        ],
    )

    entries = logview.read(source(tmp_path))["entries"]

    assert [e["message"].splitlines()[0] for e in entries] == ["event=n2", "event=n1"]
    assert entries[1]["message"].endswith("ValueError: boom")


def test_limit_and_previous_rotated_file(tmp_path):
    write(tmp_path / "worker.log.1", [LINE.format(level="INFO", n=n) for n in range(1, 4)])
    write(tmp_path / "worker.log", [LINE.format(level="INFO", n=n) for n in range(4, 6)])

    entries = logview.read(source(tmp_path), limit=4)["entries"]

    assert [e["message"] for e in entries] == ["event=n5", "event=n4", "event=n3", "event=n2"]


def test_only_the_tail_is_read(tmp_path, monkeypatch):
    monkeypatch.setattr(logview, "MAX_READ_BYTES", 200)
    write(tmp_path / "worker.log", [LINE.format(level="INFO", n=n) for n in range(100)])

    entries = logview.read(source(tmp_path), limit=1000)["entries"]

    assert 0 < len(entries) < 10
    assert entries[0]["message"] == "event=n99"


def test_long_message_is_cut(tmp_path):
    write(tmp_path / "worker.log", [LINE.format(level="INFO", n=1) + "x" * 10000])

    [entry] = logview.read(source(tmp_path))["entries"]

    assert len(entry["message"]) == logview.MAX_MESSAGE_CHARS + 2


def test_missing_file(tmp_path):
    assert logview.read(source(tmp_path)) == {"found": False, "entries": []}


def test_sources_are_a_fixed_list():
    assert {
        name: (s.directory, s.file_name) for name, s in logview.sources("/w", "/k").items()
    } == {
        "worker": ("/k", "worker.log"),
        "web": ("/w", "app.log"),
        "access": ("/w", "access.log"),
    }
