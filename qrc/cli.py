"""Command line entry point."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from . import __version__
from .cbom import render_cbom
from .classify import classify, list_primitives
from .filescan import scan_path
from .inventory import DiscoveryItem
from .report import (
    AuditReport,
    exceeds_fail_threshold,
    render_json,
    render_markdown,
    render_text,
)
from .risk import build_remediation_plan
from .scan import discover_environment, scan_environment
from .tls import TLSProbeResult, discover_tls_endpoint


def _run_classify(args: argparse.Namespace) -> int:
    if args.list:
        primitives = list_primitives()
        if args.format == "json":
            print(json.dumps(list(primitives), indent=2))
        else:
            for name in primitives:
                print(name)
        return 0

    if not args.primitive:
        print("classify: provide a primitive name or use --list", file=sys.stderr)
        return 2

    finding = classify(args.primitive)
    if args.format == "json":
        print(json.dumps(finding.to_dict(), indent=2))
        return 0

    print(f"{finding.primitive}: {finding.exposure.value}")
    print(f"  category:     {finding.category.value}")
    print(f"  replace with: {finding.replacement}")
    print(f"  why:          {finding.rationale}")
    return 0


def _run_scan(args: argparse.Namespace) -> int:
    result = scan_environment()
    extra_discoveries: list[DiscoveryItem] = []
    tls_probes: list[TLSProbeResult] = []

    for path_str in args.path:
        try:
            extra_discoveries.extend(scan_path(path_str))
        except FileNotFoundError as exc:
            print(f"scan: {exc}", file=sys.stderr)
            return 2

    for target in args.host:
        probe, tls_items = discover_tls_endpoint(target, timeout=args.timeout)
        tls_probes.append(probe)
        extra_discoveries.extend(tls_items)

    if args.format == "json":
        payload = {
            "environment": result.to_dict(),
            "discoveries": [item.to_dict() for item in extra_discoveries],
            "tls_probes": [probe.to_dict() for probe in tls_probes],
        }
        print(json.dumps(payload, indent=2))
        return 0

    print(f"Python: {result.python_version}")
    if result.openssl_version:
        print(f"SSL library: {result.openssl_version}")
    print("TLS-related packages:")
    if result.tls_packages:
        for pkg in result.tls_packages:
            print(f"  {pkg.name}=={pkg.version}")
    else:
        print("  (none found)")

    if tls_probes:
        print("TLS endpoints:")
        for probe in tls_probes:
            if probe.error:
                print(f"  {probe.host}:{probe.port} -> ERROR: {probe.error}")
            else:
                cert_info = probe.cert_key_algorithm or "unknown-cert"
                print(
                    f"  {probe.host}:{probe.port} -> {probe.protocol} "
                    f"{probe.cipher_name} (cert: {cert_info})"
                )

    if extra_discoveries:
        print("Discovered cryptographic assets:")
        for item in extra_discoveries:
            print(
                f"  [{item.finding.exposure.value}] {item.finding.primitive} "
                f"at {item.location} — {item.detail}"
            )
    return 0


def _run_audit(args: argparse.Namespace) -> int:
    env_result = scan_environment()
    discoveries: list[DiscoveryItem] = []
    tls_probes: list[TLSProbeResult] = []

    if not args.no_env:
        discoveries.extend(discover_environment())

    for path_str in args.path:
        try:
            discoveries.extend(scan_path(path_str))
        except FileNotFoundError as exc:
            print(f"audit: {exc}", file=sys.stderr)
            return 2

    for target in args.host:
        probe, tls_items = discover_tls_endpoint(target, timeout=args.timeout)
        tls_probes.append(probe)
        discoveries.extend(tls_items)

    plan = build_remediation_plan(
        discoveries,
        data_lifetime_years=args.data_lifetime,
        quantum_horizon_years=args.horizon,
    )
    report = AuditReport(
        environment=env_result,
        data_lifetime_years=args.data_lifetime,
        quantum_horizon_years=args.horizon,
        plan=plan,
        scanned_paths=tuple(args.path),
        tls_probes=tuple(tls_probes),
    )

    if args.format == "json":
        rendered = render_json(report)
    elif args.format == "markdown":
        rendered = render_markdown(report)
    elif args.format == "cbom":
        rendered = render_cbom(report)
    else:
        rendered = render_text(report)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
        print(f"Audit report written to {out_path}")
    else:
        print(rendered)

    if exceeds_fail_threshold(plan, args.fail_on):
        return 2
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="qrc",
        description="Post-quantum readiness auditing for small organisations.",
    )
    parser.add_argument("--version", action="version", version=f"qrc {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    c = sub.add_parser("classify", help="Classify a named cryptographic primitive")
    c.add_argument("primitive", nargs="?", help="e.g. rsa, ecdsa, aes-128, sha-256, ml-kem")
    c.add_argument("--list", action="store_true", help="List supported canonical primitives")
    c.add_argument("--format", choices=("text", "json"), default="text", help="Output format")

    s = sub.add_parser("scan", help="Discover cryptography in the environment, paths, or TLS hosts")
    s.add_argument(
        "--path",
        action="append",
        default=[],
        help="Directory or file to scan for SSH keys, X.509 certs, and manifests (repeatable)",
    )
    s.add_argument(
        "--host",
        action="append",
        default=[],
        help="Opt-in live TLS endpoint to probe, e.g. example.com or example.com:443 (repeatable)",
    )
    s.add_argument("--timeout", type=float, default=5.0, help="TLS probe timeout in seconds")
    s.add_argument("--format", choices=("text", "json"), default="text", help="Output format")

    a = sub.add_parser(
        "audit",
        help="Run discovery, HNDL risk weighting, and generate a prioritised remediation plan",
    )
    a.add_argument(
        "--path",
        action="append",
        default=[],
        help="Directory or file to scan for SSH keys, X.509 certs, and manifests (repeatable)",
    )
    a.add_argument(
        "--host",
        action="append",
        default=[],
        help="Opt-in live TLS endpoint to probe, e.g. example.com:443 (repeatable)",
    )
    a.add_argument(
        "--no-env",
        action="store_true",
        help="Skip scanning the local Python runtime and installed packages",
    )
    a.add_argument(
        "--data-lifetime",
        type=float,
        default=5.0,
        help="Years data must remain confidential (Mosca's X, default: 5)",
    )
    a.add_argument(
        "--horizon",
        type=float,
        default=10.0,
        help="Estimated years to a cryptographically relevant quantum computer (Mosca's Z, default: 10)",
    )
    a.add_argument("--timeout", type=float, default=5.0, help="TLS probe timeout in seconds")
    a.add_argument(
        "--format",
        choices=("text", "markdown", "json", "cbom"),
        default="text",
        help="Report output format (including CycloneDX 1.6 cbom)",
    )
    a.add_argument("--output", help="Optional path to write the rendered report")
    a.add_argument(
        "--fail-on",
        choices=("p0", "p1", "p2", "p3"),
        help="Exit with code 2 if any finding meets or exceeds this priority (for CI)",
    )

    args = parser.parse_args(argv)

    if args.command == "classify":
        return _run_classify(args)
    if args.command == "scan":
        return _run_scan(args)
    if args.command == "audit":
        return _run_audit(args)

    return 1
