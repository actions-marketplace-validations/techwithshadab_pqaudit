"""Backwards-compatibility shim for `pqaudit` (PostQuantum Commons).

Prefer importing from `pqaudit` directly.
"""

from pqaudit import *  # noqa: F401, F403
from pqaudit import __all__, __version__
