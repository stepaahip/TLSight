from ssl_monitor.common.version import __version__, build_info


def test_unknown_build_values_are_none():
    info = build_info({})

    assert info.version == __version__
    assert info.commit is None
    assert info.build_date is None
    assert info.display() == f"v{__version__}"


def test_commit_is_shortened():
    info = build_info({"GIT_COMMIT": "0123456789abcdef0123", "BUILD_DATE": "2026-12-08"})

    assert info.commit == "0123456789ab"
    assert info.display() == f"v{__version__} (0123456789ab)"
    assert info.build_date == "2026-12-08"
