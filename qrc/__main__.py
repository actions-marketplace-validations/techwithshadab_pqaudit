"""Backwards-compatibility entry point for `python -m qrc` -> `pqcheck`."""

from pqcheck.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
