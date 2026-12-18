"""Backwards-compatibility entry point for `python -m qrc` -> `pqaudit`."""

from pqaudit.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
