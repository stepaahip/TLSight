"""Version and build metadata (first log line, UI, /health, metrics).

`__version__` is the next release (SemVer, `-dev` until tagged). Commit and build date come
from the image build arguments GIT_COMMIT and BUILD_DATE; unknown values are None.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass

__version__ = "1.0.0-rc.1"

PROJECT_URL = "https://github.com/stepaahip/tlsight"
COPYRIGHT_HOLDER = "stepaahip"
FIRST_YEAR = 2026  # first commit; the footer shows FIRST_YEAR-<current year>


@dataclass(frozen=True, slots=True)
class BuildInfo:
    version: str
    commit: str | None
    build_date: str | None

    def display(self) -> str:
        """`v0.2.0-dev (abc1234)` or `v0.2.0-dev`."""
        return f"v{self.version} ({self.commit})" if self.commit else f"v{self.version}"


def build_info(env: Mapping[str, str] | None = None) -> BuildInfo:
    env = os.environ if env is None else env
    commit = (env.get("GIT_COMMIT") or "").strip()[:12] or None
    build_date = (env.get("BUILD_DATE") or "").strip() or None
    return BuildInfo(version=__version__, commit=commit, build_date=build_date)
