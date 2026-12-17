"""Backwards-compatibility shim for `pqcheck` (PostQuantum Commons).

Prefer importing from `pqcheck` directly.
"""

from pqcheck import *  # noqa: F401, F403
from pqcheck import __all__, __version__
