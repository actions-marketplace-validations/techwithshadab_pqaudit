"""Command line entry point."""

import argparse

from . import __version__
from .classify import classify


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="qrc",
        description="Post-quantum readiness auditing for small organisations.",
    )
    parser.add_argument("--version", action="version", version=f"qrc {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    c = sub.add_parser("classify", help="Classify a named cryptographic primitive")
    c.add_argument("primitive", help="e.g. rsa, ecdsa, aes-128")

    sub.add_parser("scan", help="Discover cryptography in the current environment")

    args = parser.parse_args(argv)

    if args.command == "classify":
        f = classify(args.primitive)
        print(f"{f.primitive}: {f.exposure.value}")
        print(f"  replace with: {f.replacement}")
        print(f"  why: {f.rationale}")
        return 0

    if args.command == "scan":
        print("scan: not implemented yet")
        return 1

    return 1
