import io
import logging
import os
import stat

import pytest

from tlsight.common.config import LogConfig
from tlsight.common.logs import LogSetupError, log_startup, set_log_level, setup_logging
from tlsight.common.version import BuildInfo


@pytest.fixture
def restore_root_logger():
    root = logging.getLogger()
    saved = (list(root.handlers), root.level)
    yield
    for handler in list(root.handlers):
        root.removeHandler(handler)
        handler.close()
    for handler in saved[0]:
        root.addHandler(handler)
    root.setLevel(saved[1])


@pytest.mark.usefixtures("restore_root_logger")
def test_writes_file_and_stream_in_same_format(tmp_path):
    stream = io.StringIO()
    logger = setup_logging(LogConfig(dir=str(tmp_path)), "worker.log", stream=stream)

    logger.info("event=check_result host=example.test")

    file_text = (tmp_path / "worker.log").read_text()
    assert "INFO root event=check_result host=example.test" in file_text
    assert file_text == stream.getvalue()
    assert stat.S_IMODE(os.stat(tmp_path / "worker.log").st_mode) == 0o640


@pytest.mark.usefixtures("restore_root_logger")
def test_masks_secrets(tmp_path):
    stream = io.StringIO()
    logger = setup_logging(LogConfig(dir=str(tmp_path)), "app.log", stream=stream)

    logger.warning("login failed password=hunter2 url=smtp://user:pw@mail.example.com")

    text = stream.getvalue()
    assert "hunter2" not in text
    assert ":pw@" not in text
    assert "password=***" in text


@pytest.mark.usefixtures("restore_root_logger")
def test_rotation(tmp_path):
    logger = setup_logging(
        LogConfig(dir=str(tmp_path), max_bytes=64 * 1024, backup_count=2),
        "app.log",
        stream=io.StringIO(),
    )

    for i in range(3000):
        logger.info("line %05d %s", i, "x" * 40)

    assert (tmp_path / "app.log.1").exists()
    assert (tmp_path / "app.log.2").exists()
    assert not (tmp_path / "app.log.3").exists()
    assert stat.S_IMODE(os.stat(tmp_path / "app.log.1").st_mode) == 0o640


def test_missing_directory_fails(tmp_path):
    with pytest.raises(LogSetupError, match="does not exist"):
        setup_logging(LogConfig(dir=str(tmp_path / "nope")), "app.log")


@pytest.mark.skipif(os.getuid() == 0, reason="root can write anywhere")
def test_read_only_directory_fails(tmp_path):
    tmp_path.chmod(0o500)
    try:
        with pytest.raises(LogSetupError, match="not writable"):
            setup_logging(LogConfig(dir=str(tmp_path)), "app.log")
    finally:
        tmp_path.chmod(0o700)


@pytest.mark.usefixtures("restore_root_logger")
def test_startup_line(tmp_path):
    stream = io.StringIO()
    logger = setup_logging(LogConfig(dir=str(tmp_path)), "worker.log", stream=stream)

    log_startup(logger, "worker", BuildInfo("0.2.0-dev", "abc1234", None))

    assert (
        "event=start component=worker version=0.2.0-dev commit=abc1234 build_date=unknown"
        in stream.getvalue()
    )


@pytest.mark.usefixtures("restore_root_logger")
def test_masks_secrets_in_tracebacks(tmp_path):
    stream = io.StringIO()
    logger = setup_logging(LogConfig(dir=str(tmp_path)), "app.log", stream=stream)

    try:
        raise RuntimeError("connect failed: token=abc123")
    except RuntimeError:
        logger.exception("event=smtp_error")

    text = stream.getvalue()
    assert "abc123" not in text
    assert "token=***" in text


def test_access_log_has_its_own_file(tmp_path):
    from tlsight.common.logs import setup_access_log

    stream = io.StringIO()
    logger = setup_access_log(LogConfig(dir=str(tmp_path)), "access.log", stream=stream)
    try:
        logger.info('client=127.0.0.1 method=GET path="/" status=200')

        text = (tmp_path / "access.log").read_text()
        assert 'tlsight.access client=127.0.0.1 method=GET path="/" status=200' in text
        assert text == stream.getvalue()
        assert logger.propagate is False  # not repeated in app.log
        assert stat.S_IMODE(os.stat(tmp_path / "access.log").st_mode) == 0o640
    finally:
        for handler in list(logger.handlers):
            logger.removeHandler(handler)
            handler.close()
        logger.propagate = True


def test_access_log_unwritable_dir_fails(tmp_path):
    from tlsight.common.logs import setup_access_log

    with pytest.raises(LogSetupError, match="cannot open"):
        setup_access_log(LogConfig(dir=str(tmp_path / "missing")))


@pytest.fixture
def root_level():
    root = logging.getLogger()
    before = root.level
    yield root
    root.setLevel(before)


@pytest.mark.parametrize(("start", "new"), [("INFO", "ERROR"), ("ERROR", "DEBUG")])
def test_set_log_level_logs_the_change_either_way(root_level, start, new):
    """The change line is a WARNING written at the more verbose level, so it is never lost
    (going to ERROR it is written before the change, coming from ERROR after it)."""
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    root_level.addHandler(handler)
    try:
        root_level.setLevel(start)
        assert set_log_level(new, logging.getLogger("t"), "settings") is True
        assert logging.getLevelName(root_level.level) == new
        assert f"event=log_level_changed old={start} new={new} source=settings" in stream.getvalue()
        assert set_log_level(new, logging.getLogger("t"), "settings") is False
    finally:
        root_level.removeHandler(handler)
