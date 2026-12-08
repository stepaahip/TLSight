"""Application version shown in the UI, /health and logs.

`__version__` is the next release (SemVer, `-dev` until tagged). The build may add the commit
through the GIT_COMMIT build argument (Dockerfile); it is shown as `v0.2.0-dev (abc1234)`.
"""

import os

__version__ = "0.2.0-dev"


def version_string() -> str:
    commit = os.getenv("GIT_COMMIT", "").strip()[:12]
    return f"v{__version__} ({commit})" if commit else f"v{__version__}"
