"""Command line entry point."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
from pathlib import Path
import sys
from typing import Any, Sequence

from . import __version__
from .aiscan import extract_mcp_remote_hosts
from .awsinventory import AwsInventoryError, collect_aws_inventory
from .cloudinventory import CloudInventoryError, collect_azure_inventory, collect_gcp_inventory
from .aggregate import (
    aggregate_report_files,
    portfolio_exceeds_fail_threshold,
    render_portfolio_cbom,
    render_portfolio_html,
    render_portfolio_json,
    render_portfolio_markdown,
    render_portfolio_text,
)
from .cbom import CBOM_SPECS, DEFAULT_CBOM_SPEC, render_cbom
from .classify import classify, list_primitives
from .config import PQAuditConfig, STARTER_PROFILES, load_config, render_starter_config
from .diff import (
    diff_report_files,
    diff_reports,
    load_report,
    render_diff_json,
    render_diff_markdown,
    render_diff_text,
)
from .filescan import scan_path
from .fleet import discover_ct_hosts, load_targets_file
from .htmlreport import render_badge_svg, render_html
from .inventory import DiscoveryItem, SuppressedFinding
from .mcp import serve_mcp_stdio
from .pcap import audit_pcap_file
from .policy import (
    COMPLIANCE_POLICIES,
    evaluate_policy,
    list_policies,
    resolve_policy_id,
)
from .iacfix import ManualStep
from .policyrules import BASELINE
from .remediate import generate_manual_steps, generate_remediation_patches
from .report import (
    REPORT_VIEWS,
    AuditReport,
    exceeds_fail_threshold,
    fails_pq_kex_policy,
    render_agent_json,
    render_json,
    render_markdown,
    render_text,
)
from .risk import (
    ORG_PROFILES,
    TARGET_TYPES,
    RemediationItem,
    build_remediation_plan,
    filter_plan_by_confidence,
    resolve_org_profile,
    resolve_target_type,
)
from .rulefiles import check_rule, load_rules, read_rule_file
from .safeapply import LEFT_ALONE, ROLLED_BACK, FixResult, apply_safely
from .sarif import render_sarif
from .sbom import enrich_sbom_file
from .scan import discover_environment, scan_environment
from .servertest import server_name
from .ssh import SSHProbeResult, discover_ssh_endpoint, parse_ssh_target
from .standards import render_standards_json, render_standards_text
from .tls import TLSProbeResult, describe_tls_probe, discover_tls_endpoint, parse_endpoint_target
from .verify import FIXED, NOT_CHECKED, FixCheck, verify_host, verify_path


def _pq_kex_gate_fails(
    args: argparse.Namespace,
    tls_probes: Sequence[Any],
    ssh_probes: Sequence[Any],
) -> bool:
    """Evaluate the --require-pq-kex / --require-mlkem CI gate.

    --require-mlkem implies the gate and tightens the SSH side to FIPS 203 ML-KEM.
    """
    strict = bool(getattr(args, "require_mlkem", False))
    if not (strict or getattr(args, "require_pq_kex", False)):
        return False
    return fails_pq_kex_policy(tuple(tls_probes), tuple(ssh_probes), require_mlkem=strict)


def _probe_endpoints_parallel(
    tls_targets: list[str],
    ssh_targets: list[str],
    timeout: float,
) -> tuple[list[TLSProbeResult], list[SSHProbeResult], list[DiscoveryItem]]:
    """Probe multiple TLS/STARTTLS and SSHv2 endpoints concurrently in deterministic order."""
    # Validate target syntax up front
    for target in tls_targets:
        parse_endpoint_target(target)
    for target in ssh_targets:
        parse_ssh_target(target)

    tls_results: list[tuple[TLSProbeResult, tuple[DiscoveryItem, ...]]] = []
    ssh_results: list[tuple[SSHProbeResult, tuple[DiscoveryItem, ...]]] = []
    total = len(tls_targets) + len(ssh_targets)
    if total == 0:
        return ([], [], [])

    if total == 1:
        if tls_targets:
            tls_results.append(discover_tls_endpoint(tls_targets[0], timeout=timeout))
        else:
            ssh_results.append(discover_ssh_endpoint(ssh_targets[0], timeout=timeout))
    else:
        max_workers = min(8, total)
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            tls_futs = [pool.submit(discover_tls_endpoint, t, timeout) for t in tls_targets]
            ssh_futs = [pool.submit(discover_ssh_endpoint, t, timeout) for t in ssh_targets]
            tls_results = [f.result() for f in tls_futs]
            ssh_results = [f.result() for f in ssh_futs]

    tls_probes = [p for p, _ in tls_results]
    ssh_probes = [p for p, _ in ssh_results]
    discoveries: list[DiscoveryItem] = []
    for _, items in tls_results:
        discoveries.extend(items)
    for _, items in ssh_results:
        discoveries.extend(items)
    return (tls_probes, ssh_probes, discoveries)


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
    if finding.standards:
        print(f"  standards:    {finding.standards}")
    if finding.cnsa2_status:
        print(f"  cnsa 2.0:     {finding.cnsa2_status}")
    print(f"  why:          {finding.rationale}")
    return 0


def _expand_fleet_targets(
    tls_hosts: list[str],
    ssh_hosts: list[str],
    targets_files: list[str],
    ct_domains: list[str],
    *,
    timeout: float,
    ct_max_hosts: int,
) -> tuple[list[str], list[str]]:
    """Combine explicit hosts, --targets-file files, and opt-in --discover-ct domains."""
    tls_out: dict[str, None] = {h: None for h in tls_hosts}
    ssh_out: dict[str, None] = {h: None for h in ssh_hosts}

    for tf in targets_files:
        parsed = load_targets_file(tf)
        for h in parsed.tls_targets:
            tls_out.setdefault(h, None)
        for s in parsed.ssh_targets:
            ssh_out.setdefault(s, None)

    for domain in ct_domains:
        for host in discover_ct_hosts(domain, timeout=timeout, max_hosts=ct_max_hosts):
            tls_out.setdefault(host, None)

    return (list(tls_out.keys()), list(ssh_out.keys()))


def _run_scan(args: argparse.Namespace) -> int:
    result = scan_environment()
    extra_discoveries: list[DiscoveryItem] = []
    tls_probes: list[TLSProbeResult] = []
    try:
        rules = load_rules(args.rules)
    except (ValueError, OSError) as exc:
        print(f"scan: {exc}", file=sys.stderr)
        return 2

    for path_str in args.path:
        try:
            extra_discoveries.extend(scan_path(path_str, include_tests=args.include_tests, rules=rules))
        except FileNotFoundError as exc:
            print(f"scan: {exc}", file=sys.stderr)
            return 2

    try:
        tls_targets, ssh_targets = _expand_fleet_targets(
            list(args.host),
            list(args.ssh),
            list(args.targets_file),
            list(args.discover_ct),
            timeout=args.timeout,
            ct_max_hosts=args.ct_max_hosts,
        )
        tls_probes, ssh_probes, net_items = _probe_endpoints_parallel(
            tls_targets,
            ssh_targets,
            timeout=args.timeout,
        )
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        print(f"scan: {exc}", file=sys.stderr)
        return 2
    extra_discoveries.extend(net_items)

    if args.format == "json":
        payload = {
            "environment": result.to_dict(),
            "discoveries": [item.to_dict() for item in extra_discoveries],
            "tls_probes": [probe.to_dict() for probe in tls_probes],
            "ssh_probes": [probe.to_dict() for probe in ssh_probes],
        }
        print(json.dumps(payload, indent=2))
        if _pq_kex_gate_fails(args, tls_probes, ssh_probes):
            return 2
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
            prefix = f"{probe.starttls}://" if probe.starttls else ""
            if probe.error:
                print(f"  {prefix}{probe.host}:{probe.port} -> ERROR: {probe.error}")
            else:
                print(f"  {prefix}{probe.host}:{probe.port} -> {describe_tls_probe(probe)}")
                if probe.hybrid_gap:
                    print(f"    Why no hybrid: {probe.hybrid_gap}")

    if ssh_probes:
        print("SSH endpoints:")
        for probe in ssh_probes:
            if probe.error:
                print(f"  ssh://{probe.host}:{probe.port} -> ERROR: {probe.error}")
            else:
                kex_info = (
                    f"PQ KEX: {', '.join(probe.pq_kex_algorithms)}"
                    if probe.pq_kex_supported
                    else "classical KEX only"
                )
                print(
                    f"  ssh://{probe.host}:{probe.port} -> {probe.banner or 'SSH-2.0'} ({kex_info})"
                )
                if probe.hybrid_gap:
                    print(f"    Why no ML-KEM: {probe.hybrid_gap}")

    if extra_discoveries:
        print("Discovered cryptographic assets:")
        for item in extra_discoveries:
            print(
                f"  [{item.finding.exposure.value}] {item.finding.primitive} "
                f"at {item.location}: {item.detail}"
            )

    if _pq_kex_gate_fails(args, tls_probes, ssh_probes):
        return 2
    return 0


def _run_audit(args: argparse.Namespace) -> int:
    cfg = PQAuditConfig()
    if args.config:
        try:
            cfg = load_config(args.config)
        except FileNotFoundError as exc:
            print(f"audit: {exc}", file=sys.stderr)
            return 2
    elif Path("pqaudit.toml").is_file():
        cfg = load_config("pqaudit.toml")

    try:
        rules = load_rules([*cfg.rules, *args.rules])
    except (ValueError, OSError) as exc:
        print(f"audit: {exc}", file=sys.stderr)
        return 2

    paths = list(cfg.paths) + list(args.path)
    hosts = list(cfg.hosts) + list(args.host)
    ssh_hosts = list(cfg.ssh_hosts) + list(args.ssh)
    targets_files = list(cfg.targets_files) + list(args.targets_file)
    no_env = args.no_env or cfg.no_env

    try:
        profile = resolve_org_profile(args.org_profile or cfg.org_profile)
        target_type = resolve_target_type(args.target_type or cfg.target_type)
    except ValueError as exc:
        print(f"audit: {exc}", file=sys.stderr)
        return 2

    if args.data_lifetime is not None:
        data_lifetime = args.data_lifetime
    elif args.org_profile is not None:
        data_lifetime = profile.data_lifetime_years
    else:
        data_lifetime = cfg.data_lifetime_years

    if args.horizon is not None:
        horizon, horizon_reason = args.horizon, "set with --horizon"
    elif args.org_profile is None and cfg.quantum_horizon_years is not None:
        horizon, horizon_reason = cfg.quantum_horizon_years, "set in the configuration file"
    else:
        horizon, horizon_reason = profile.quantum_horizon_years, profile.horizon_reason

    if data_lifetime < 0 or horizon < 0:
        print("audit: --data-lifetime and --horizon must be non-negative", file=sys.stderr)
        return 2
    fail_on = args.fail_on or cfg.fail_on

    baseline: dict[str, Any] | None = None
    if args.baseline:
        try:
            baseline = load_report(args.baseline)
        except (OSError, ValueError) as exc:
            print(f"audit: {exc}", file=sys.stderr)
            return 2

    if args.probe_mcp:
        for path_str in paths:
            for mcp_host in extract_mcp_remote_hosts(path_str):
                if mcp_host not in hosts:
                    hosts.append(mcp_host)

    policy_id: str | None = None
    if args.policy:
        try:
            policy_id = resolve_policy_id(args.policy)
        except ValueError as exc:
            print(f"audit: {exc}", file=sys.stderr)
            return 2
    elif cfg.policy.pack:
        try:
            policy_id = resolve_policy_id(cfg.policy.pack)
        except ValueError as exc:
            print(f"audit: {exc}", file=sys.stderr)
            return 2

    env_result = scan_environment()
    discoveries: list[DiscoveryItem] = []
    suppressed: list[SuppressedFinding] = []
    tls_probes: list[TLSProbeResult] = []

    if not no_env:
        discoveries.extend(discover_environment())

    for path_str in paths:
        try:
            skipped: list[SuppressedFinding] = []
            found = scan_path(
                path_str, include_tests=args.include_tests, suppressed_out=skipped, rules=rules
            )
            if len(paths) > 1:
                # Locations are relative to the path given, so `a/app.py` and `b/app.py` would both
                # be `app.py`, and one of two findings on the same line would be taken for a repeat.
                found = tuple(replace(i, location=_under(path_str, i.location)) for i in found)
                skipped = [replace(i, location=_under(path_str, i.location)) for i in skipped]
            discoveries.extend(found)
            suppressed.extend(skipped)
        except FileNotFoundError as exc:
            print(f"audit: {exc}", file=sys.stderr)
            return 2

    try:
        tls_targets, ssh_targets = _expand_fleet_targets(
            hosts,
            ssh_hosts,
            targets_files,
            list(args.discover_ct),
            timeout=args.timeout,
            ct_max_hosts=args.ct_max_hosts,
        )
        tls_probes, ssh_probes, net_items = _probe_endpoints_parallel(
            tls_targets,
            ssh_targets,
            timeout=args.timeout,
        )
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        print(f"audit: {exc}", file=sys.stderr)
        return 2
    discoveries.extend(net_items)

    if getattr(args, "aws_region", None):
        try:
            discoveries.extend(
                collect_aws_inventory(
                    args.aws_region,
                    services=tuple(args.aws_service) if args.aws_service else ("kms", "acm"),
                )
            )
        except AwsInventoryError as exc:
            print(f"audit: AWS inventory failed: {exc}", file=sys.stderr)
            return 2
    try:
        for project in args.gcp_project or ():
            discoveries.extend(collect_gcp_inventory(project, location=args.gcp_location))
        for vault in args.azure_vault or ():
            discoveries.extend(collect_azure_inventory(vault))
    except CloudInventoryError as exc:
        print(f"audit: cloud inventory failed: {exc}", file=sys.stderr)
        return 2

    resolver = (
        (lambda loc: cfg.resolve_data_lifetime(loc, default_override=data_lifetime))
        if cfg.assets
        else None
    )
    asset_pol_resolver = cfg.resolve_asset_policy if cfg.assets else None
    plan = build_remediation_plan(
        discoveries,
        data_lifetime_years=data_lifetime,
        quantum_horizon_years=horizon,
        lifetime_resolver=resolver,
        asset_policy_resolver=asset_pol_resolver,
        org_profile=profile.name,
        target_type=target_type,
        include_test_paths=bool(getattr(args, "include_test_paths", False)),
    )
    if args.min_confidence:
        try:
            plan = filter_plan_by_confidence(plan, args.min_confidence)
        except ValueError as exc:
            print(f"audit: {exc}", file=sys.stderr)
            return 2

    report = AuditReport(
        environment=env_result,
        data_lifetime_years=data_lifetime,
        quantum_horizon_years=horizon,
        horizon_reason=horizon_reason,
        plan=plan,
        scanned_paths=tuple(paths),
        tls_probes=tuple(tls_probes),
        ssh_probes=tuple(ssh_probes),
        suppressed_findings=tuple(suppressed),
        org_profile=profile.name,
        target_type=target_type,
    )
    if policy_id is not None or not cfg.policy.is_empty:
        policy_eval = evaluate_policy(
            report,
            policy_id=policy_id,
            custom_rules=cfg.policy if not cfg.policy.is_empty else None,
        )
        report = replace(report, policy_evaluation=policy_eval)
    if baseline is not None:
        report = replace(report, baseline=diff_reports(baseline, report.to_dict()))
        made_by = str(baseline.get("version") or "")
        if made_by and made_by != __version__:
            print(
                f"audit: {args.baseline} was written by pqaudit {made_by} and this is {__version__}. "
                "Anything this version finds and that one did not counts as new. "
                "Write the baseline again after an upgrade.",
                file=sys.stderr,
            )

    view = args.view
    if view == "agent":
        rendered = render_agent_json(report)
    elif args.format == "json":
        rendered = render_json(report, view=view)
    elif args.format == "markdown":
        rendered = render_markdown(report, view=view)
    elif args.format == "cbom":
        rendered = render_cbom(report, args.cbom_spec)
    elif args.format == "sarif":
        rendered = render_sarif(report)
    elif args.format == "html":
        rendered = render_html(report)
    else:
        rendered = render_text(report, view=view)

    if args.badge:
        score, grade = report.readiness_score_and_grade()
        badge_path = Path(args.badge)
        badge_path.parent.mkdir(parents=True, exist_ok=True)
        badge_path.write_text(render_badge_svg(score, grade) + "\n", encoding="utf-8")

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
        print(f"Audit report written to {out_path}")
    else:
        print(rendered)

    if exceeds_fail_threshold(_not_in_baseline(report), fail_on):
        return 2
    if _pq_kex_gate_fails(args, tls_probes, ssh_probes):
        return 2
    if _policy_fails(report):
        return 2
    return 0


def _under(path: str, location: str) -> str:
    folder = Path(path) if Path(path).is_dir() else Path(path).parent
    return location if location.startswith("arn:") or Path(location).is_absolute() else str(folder / location)


def _not_in_baseline(report: AuditReport) -> tuple[RemediationItem, ...]:
    """The findings that can fail a build: all of them, or the new ones when there is a baseline."""
    diff = report.baseline
    if diff is None:
        return report.plan
    return tuple(
        entry
        for entry in report.plan
        if diff.is_new(entry.item.source, entry.item.location, entry.item.finding.primitive)
    )


def _policy_fails(report: AuditReport) -> bool:
    """With a baseline, a violation at a finding that was already there does not fail the build."""
    policy = report.policy_evaluation
    if policy is None or policy.passed:
        return False
    if report.baseline is None:
        return True
    new = {id(entry) for entry in _not_in_baseline(report)}
    known = {(e.item.location, e.item.finding.primitive) for e in report.plan if id(e) not in new}
    return any((v.location, v.primitive) not in known for v in policy.violations)


def _run_init(args: argparse.Namespace) -> int:
    out_path = Path(args.output)
    if out_path.exists() and not args.force:
        print(f"init: {out_path} already exists (use --force to overwrite)", file=sys.stderr)
        return 2
    try:
        content = render_starter_config(args.profile)
    except ValueError as exc:
        print(f"init: {exc}", file=sys.stderr)
        return 2
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(content, encoding="utf-8")
    print(f"Created {out_path} using '{args.profile}' profile.")
    return 0


def _run_diff(args: argparse.Namespace) -> int:
    try:
        result = diff_report_files(args.baseline, args.current)
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"diff: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        print(render_diff_json(result))
    elif args.format == "markdown":
        print(render_diff_markdown(result))
    else:
        print(render_diff_text(result))

    if args.fail_on_regression and result.has_regressions:
        return 2
    return 0


def _run_standards(args: argparse.Namespace) -> int:
    if args.format == "json":
        print(render_standards_json())
    else:
        print(render_standards_text())
    return 0


def _run_enrich_sbom(args: argparse.Namespace) -> int:
    if args.data_lifetime < 0 or (args.horizon is not None and args.horizon < 0):
        print("enrich-sbom: --data-lifetime and --horizon must be non-negative", file=sys.stderr)
        return 2
    policy_id: str | None = None
    if args.policy:
        try:
            policy_id = resolve_policy_id(args.policy)
        except ValueError as exc:
            print(f"enrich-sbom: {exc}", file=sys.stderr)
            return 2
    try:
        report = enrich_sbom_file(
            args.sbom,
            data_lifetime_years=args.data_lifetime,
            quantum_horizon_years=args.horizon,
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"enrich-sbom: {exc}", file=sys.stderr)
        return 2

    if policy_id is not None:
        report = replace(report, policy_evaluation=evaluate_policy(report, policy_id=policy_id))

    if args.format == "json":
        rendered = render_json(report)
    elif args.format == "markdown":
        rendered = render_markdown(report)
    elif args.format == "text":
        rendered = render_text(report)
    elif args.format == "sarif":
        rendered = render_sarif(report)
    elif args.format == "html":
        rendered = render_html(report)
    else:
        rendered = render_cbom(report, args.cbom_spec)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
        print(f"Enriched CBOM report written to {out_path}")
    else:
        print(rendered)

    if exceeds_fail_threshold(report.plan, args.fail_on):
        return 2
    if report.policy_evaluation is not None and not report.policy_evaluation.passed:
        return 2
    return 0


def _run_pcap(args: argparse.Namespace) -> int:
    if args.data_lifetime < 0 or (args.horizon is not None and args.horizon < 0):
        print("pcap: --data-lifetime and --horizon must be non-negative", file=sys.stderr)
        return 2
    policy_id: str | None = None
    if args.policy:
        try:
            policy_id = resolve_policy_id(args.policy)
        except ValueError as exc:
            print(f"pcap: {exc}", file=sys.stderr)
            return 2
    try:
        analysis, report = audit_pcap_file(
            args.capture,
            data_lifetime_years=args.data_lifetime,
            quantum_horizon_years=args.horizon,
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"pcap: {exc}", file=sys.stderr)
        return 2

    if policy_id is not None:
        report = replace(report, policy_evaluation=evaluate_policy(report, policy_id=policy_id))

    if args.format == "json":
        payload = report.to_dict()
        payload["pcap"] = {
            "capture_format": analysis.capture_format,
            "packet_count": analysis.packet_count,
            "tls_flows": [f.to_dict() for f in analysis.tls_flows],
            "ssh_flows": [f.to_dict() for f in analysis.ssh_flows],
        }
        rendered = json.dumps(payload, indent=2)
    elif args.format == "markdown":
        rendered = render_markdown(report)
    elif args.format == "cbom":
        rendered = render_cbom(report, args.cbom_spec)
    elif args.format == "sarif":
        rendered = render_sarif(report)
    elif args.format == "html":
        rendered = render_html(report)
    else:
        header = (
            f"PCAP Capture: {analysis.path} ({analysis.capture_format}, "
            f"{analysis.packet_count} packet(s), {len(analysis.tls_flows)} TLS flow(s), "
            f"{len(analysis.ssh_flows)} SSH flow(s))\n"
        )
        rendered = header + render_text(report)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
        print(f"PCAP audit report written to {out_path}")
    else:
        print(rendered)

    if exceeds_fail_threshold(report.plan, args.fail_on):
        return 2
    strict_mlkem = bool(getattr(args, "require_mlkem", False))
    if args.require_pq_kex or strict_mlkem:
        has_classical_tls = any(
            not f.hybrid_pqc_selected and not f.hybrid_pqc_offered for f in analysis.tls_flows
        )
        has_classical_ssh = any(
            not (f.mlkem_kex_supported if strict_mlkem else f.pq_kex_supported)
            for f in analysis.ssh_flows
        )
        if has_classical_tls or has_classical_ssh:
            return 2
    if report.policy_evaluation is not None and not report.policy_evaluation.passed:
        return 2
    return 0


def _run_policies(args: argparse.Namespace) -> int:
    policies = list_policies()
    if args.format == "json":
        print(json.dumps(list(policies), indent=2))
        return 0
    for p in policies:
        print(f"{p['policy_id']}: {p['name']}")
        print(f"  authority: {p['authority']}")
        print(f"  deadline:  {p['deadline']}")
        print(f"  summary:   {p['summary']}")
        for rule in p["rules"]:
            own = "a pqaudit check, see " if rule["basis"] == BASELINE else ""
            print(f"    - {rule['asks']} ({own}{rule['source']}: {rule['url']})")
    return 0


def _run_aggregate(args: argparse.Namespace) -> int:
    try:
        portfolio = aggregate_report_files(args.reports, baseline_path=args.baseline)
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"aggregate: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        rendered = render_portfolio_json(portfolio)
    elif args.format == "markdown":
        rendered = render_portfolio_markdown(portfolio)
    elif args.format == "cbom":
        rendered = render_portfolio_cbom(portfolio, spec_version=args.cbom_spec)
    elif args.format == "html":
        rendered = render_portfolio_html(portfolio)
    else:
        rendered = render_portfolio_text(portfolio)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
        print(f"Portfolio report written to {out_path}")
    else:
        print(rendered)

    if portfolio_exceeds_fail_threshold(portfolio, args.fail_on):
        return 2
    return 0


def _fix_lines(result: FixResult) -> list[str]:
    """Describe what happened to one file, for people."""
    lines = [f"{result.path} ({server_name(result.config_type)}): {result.status.replace('_', ' ')}", f"  {result.detail}"]
    mark = "tried, then taken back:" if result.status == ROLLED_BACK else "*"
    lines += [f"  {mark} {change}" for change in result.changes]
    lines += [f"  gone from the scan: {finding}" for finding in result.fixed]
    if result.test_command:
        lines.append(f"  tested with: {result.test_command}")
    if result.server_message and not result.done:
        lines += ["  the server said:", *(f"    {line}" for line in result.server_message.splitlines())]
    if result.backup:
        lines.append(f"  old file: {result.backup}")
    return lines


def _step_lines(step: ManualStep) -> list[str]:
    return [
        f"{step.location}",
        f"  {step.title}",
        f"  Not done for you: {step.why_manual}",
        *(f"    {line}" for line in step.snippet.splitlines()),
        f"  Source: {step.source}",
    ]


def _run_remediate(args: argparse.Namespace) -> int:
    try:
        patches = generate_remediation_patches(args.path)
        steps = generate_manual_steps(args.path)
        results: tuple[FixResult, ...] = ()
        if args.apply:
            results = apply_safely(
                patches,
                root=args.path,
                backup=not args.no_backup,
                test=not args.no_test,
                any_folder=args.test,
                require_test=args.require_test,
            )
    except (ValueError, OSError) as exc:
        print(f"remediate: {exc}", file=sys.stderr)
        return 2

    changed = [r for r in results if r.status not in (ROLLED_BACK, LEFT_ALONE)]
    if args.format == "json":
        payload = {
            "path": args.path,
            "applied": bool(args.apply),
            "applied_files": [r.path for r in changed],
            "patch_count": len(patches),
            "patches": [p.to_dict() for p in patches],
            "results": [r.to_dict() for r in results],
            "manual_steps": [step.to_dict() for step in steps],
        }
        rendered = json.dumps(payload, indent=2)
    elif args.format == "text":
        blocks = [
            "\n".join([
                f"=== {p.path} ({p.config_type}) ===",
                *(f"  * {c}" for c in p.changes),
                *([f"  Needs {p.needs}"] if p.needs else []),
                "",
                p.unified_diff,
            ])
            for p in patches
        ] or ["No supported TLS/SSH config remediation patches needed."]
        if steps:
            blocks.append("\n\n".join(["=== Needs a decision from you ===", *("\n".join(_step_lines(s)) for s in steps)]))
        rendered = "\n".join(blocks)
    elif not patches:
        rendered = "# No supported TLS/SSH config remediation patches needed."
    else:
        rendered = "\n".join(p.unified_diff for p in patches)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
        print(f"Remediation output written to {out_path}")
    else:
        print(rendered)

    # The report goes to standard error, so that a diff or JSON on standard output stays clean.
    if steps and args.format == "diff":
        print(f"{len(steps)} more fix(es) need a decision from you. See them with --format text.", file=sys.stderr)
    for result in results:
        print("\n".join(_fix_lines(result)), file=sys.stderr)
    if changed:
        print(
            f"Changed {len(changed)} of {len(results)} file(s). No server was reloaded. Reload yours when you are "
            "ready, then check it with `pqaudit verify-fix --host <host>`.",
            file=sys.stderr,
        )
        if any(r.config_type == "openssh" for r in changed):
            print("Keep your current SSH session open until a new one works.", file=sys.stderr)
    return 0 if all(r.done for r in results) else 1


def _run_verify_fix(args: argparse.Namespace) -> int:
    """Answer 0 when every fix holds, 1 when one does not, and 2 when one could not be checked."""
    if not args.path and not args.host:
        print("verify-fix: name what you changed with --path, or the server with --host", file=sys.stderr)
        return 2
    try:
        before = load_report(args.baseline) if args.baseline else None
        checks: list[FixCheck] = [verify_path(p, primitive=args.primitive, before=before) for p in args.path]
        checks += [verify_host(host, timeout=args.timeout) for host in args.host]
    except (ValueError, OSError) as exc:
        print(f"verify-fix: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        print(json.dumps({"checks": [check.to_dict() for check in checks]}, indent=2))
    else:
        for check in checks:
            print(f"{check.target}: {check.status.replace('_', ' ')}")
            print(f"  {check.summary}")
            for finding in check.gone:
                print(f"  gone: [{finding.priority}] {finding.primitive}: {finding.detail}")
            for finding in check.open:
                print(f"  open: [{finding.priority}] {finding.primitive} at {finding.location}: {finding.detail}")
    if any(check.status == NOT_CHECKED for check in checks):
        return 2
    return 0 if all(check.status == FIXED for check in checks) else 1


def _run_check_rules(args: argparse.Namespace) -> int:
    """Run every rule in the files on its own examples. Answers 1 when one does not hold."""
    failed = 0
    for path in args.files:
        try:
            rules = read_rule_file(path)
        except (ValueError, OSError) as exc:
            print(f"check-rules: {exc}", file=sys.stderr)
            return 2
        for number, rule in enumerate(rules, start=1):
            problems = check_rule(rule)
            failed += bool(problems)
            print(f"{'FAIL' if problems else 'ok  '} {path}, rule {number}: {', '.join(rule.languages)} `{rule.name}`")
            for problem in problems:
                print(f"       {problem}")
    print(f"{failed} rule(s) need work." if failed else "Every rule holds.")
    return 1 if failed else 0


def _add_rules_option(command: argparse.ArgumentParser) -> None:
    command.add_argument(
        "--rules",
        action="append",
        default=[],
        metavar="FILE",
        help="JSON file with detection rules of your own, for example for an in-house library (repeatable)",
    )


def _add_cbom_spec(command: argparse.ArgumentParser) -> None:
    command.add_argument(
        "--cbom-spec",
        choices=CBOM_SPECS,
        default=DEFAULT_CBOM_SPEC,
        help="CycloneDX version for --format cbom (default: 1.6). 1.7 adds algorithm families and curves",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pqaudit",
        description="Post-quantum readiness auditing for small organisations.",
    )
    parser.add_argument("--version", action="version", version=f"pqaudit {__version__}")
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
        help="Opt-in live TLS endpoint, e.g. example.com, h3://example.com (HTTP/3), smtp://mail.example.com:587, postgres://db.example.com (repeatable)",
    )
    s.add_argument(
        "--ssh",
        action="append",
        default=[],
        help="Opt-in live SSHv2 endpoint to inspect KEXINIT (no login), e.g. github.com:22 (repeatable)",
    )
    s.add_argument(
        "--targets-file",
        action="append",
        default=[],
        help="Newline-delimited file of HTTPS, STARTTLS, and ssh:// endpoints to probe in parallel (repeatable)",
    )
    s.add_argument(
        "--discover-ct",
        action="append",
        default=[],
        help="Opt-in Certificate Transparency (crt.sh) subdomain discovery for a domain (repeatable)",
    )
    s.add_argument(
        "--ct-max-hosts",
        type=int,
        default=50,
        help="Maximum hostnames to probe per --discover-ct domain (default: 50)",
    )
    s.add_argument(
        "--require-pq-kex",
        action="store_true",
        help="Exit with code 2 unless every probed TLS endpoint negotiates, and every SSH endpoint offers, hybrid/pure PQC key exchange",
    )
    s.add_argument(
        "--require-mlkem",
        action="store_true",
        help="Stricter form of --require-pq-kex: only FIPS 203 ML-KEM counts, "
        "not sntrup761 or a Kyber draft (required for CNSA 2.0 and NIST IR 8547)",
    )
    s.add_argument(
        "--scan-tests",
        "--include-tests",
        dest="include_tests",
        action="store_true",
        help=(
            "DISCOVERY: walk test and fixture directories too. Off by default. "
            "Distinct from --score-tests, which decides whether what is found there "
            "counts against the score."
        ),
    )
    s.add_argument("--timeout", type=float, default=5.0, help="TLS probe timeout in seconds")
    _add_rules_option(s)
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
        help="Opt-in live TLS endpoint, e.g. example.com:443, h3://example.com (HTTP/3), smtp://mail.example.com:587, postgres://db.example.com (repeatable)",
    )
    a.add_argument(
        "--ssh",
        action="append",
        default=[],
        help="Opt-in live SSHv2 endpoint to inspect KEXINIT (no login), e.g. host:22 (repeatable)",
    )
    a.add_argument(
        "--targets-file",
        action="append",
        default=[],
        help="Newline-delimited file of HTTPS, STARTTLS, and ssh:// endpoints to probe in parallel (repeatable)",
    )
    a.add_argument(
        "--discover-ct",
        action="append",
        default=[],
        help="Opt-in Certificate Transparency (crt.sh) subdomain discovery for a domain (repeatable)",
    )
    a.add_argument(
        "--ct-max-hosts",
        type=int,
        default=50,
        help="Maximum hostnames to probe per --discover-ct domain (default: 50)",
    )
    a.add_argument(
        "--policy",
        help=(
            "Compliance policy pack to enforce (e.g. "
            + ", ".join(sorted(COMPLIANCE_POLICIES))
            + ")"
        ),
    )
    a.add_argument(
        "--org-profile",
        choices=tuple(sorted(ORG_PROFILES)),
        default=None,
        help="Organization size/sector preset calibrating migration time Y, data lifetime X, and CRQC horizon Z",
    )
    a.add_argument(
        "--target-type",
        choices=TARGET_TYPES,
        default=None,
        help=(
            "Opt-in target context mode (app, library, protocol, infra, ai-agent, "
            "consensus-bound; default: app)"
        ),
    )
    a.add_argument(
        "--score-tests",
        "--include-test-paths",
        dest="include_test_paths",
        action="store_true",
        help=(
            "SCORING: count cryptography found in test, fixture, example and documentation "
            "paths against the score. Off by default, because test suites deliberately "
            "contain weak and expired cryptography. Distinct from --scan-tests, which "
            "decides whether those paths are walked at all."
        ),
    )
    a.add_argument(
        "--view",
        choices=REPORT_VIEWS,
        default="developer",
        help="Report persona view (developer, executive, auditor, agent; default: developer)",
    )
    a.add_argument(
        "--min-confidence",
        choices=("high", "medium", "low"),
        default=None,
        help="Minimum discovery confidence level to include in scoring and gating",
    )
    a.add_argument(
        "--probe-mcp",
        action="store_true",
        help="Opt-in live TLS hybrid ML-KEM probing for remote https:// MCP servers found in MCP configs",
    )
    a.add_argument(
        "--aws-region",
        metavar="REGION",
        help=(
            "EXPERIMENTAL: inventory AWS KMS keys and ACM certificates in this region, "
            "read-only. Credentials come from AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY "
            "(and AWS_SESSION_TOKEN). Only List and Describe calls are made."
        ),
    )
    a.add_argument(
        "--aws-service",
        action="append",
        choices=("kms", "acm"),
        help="Limit --aws-region to one service. Repeatable. Default: both.",
    )
    a.add_argument(
        "--gcp-project",
        action="append",
        metavar="PROJECT",
        help=(
            "EXPERIMENTAL: inventory the Cloud KMS keys of this Google Cloud project, read-only. Repeatable. "
            "The access token comes from CLOUDSDK_AUTH_ACCESS_TOKEN or GOOGLE_OAUTH_ACCESS_TOKEN, "
            "for example from `gcloud auth print-access-token`."
        ),
    )
    a.add_argument(
        "--gcp-location",
        metavar="LOCATION",
        help="Limit --gcp-project to one location, such as europe-west1. Default: every location.",
    )
    a.add_argument(
        "--azure-vault",
        action="append",
        metavar="VAULT",
        help=(
            "EXPERIMENTAL: inventory the keys and certificates of this Azure Key Vault or Managed HSM, by name or "
            "address, read-only. Repeatable. The access token comes from AZURE_ACCESS_TOKEN, for example from "
            "`az account get-access-token --resource https://vault.azure.net --query accessToken -o tsv`."
        ),
    )
    a.add_argument(
        "--require-pq-kex",
        action="store_true",
        help="Exit with code 2 unless every probed TLS endpoint negotiates, and every SSH endpoint offers, hybrid/pure PQC key exchange",
    )
    a.add_argument(
        "--require-mlkem",
        action="store_true",
        help="Stricter form of --require-pq-kex: only FIPS 203 ML-KEM counts, "
        "not sntrup761 or a Kyber draft (required for CNSA 2.0 and NIST IR 8547)",
    )
    a.add_argument(
        "--scan-tests",
        "--include-tests",
        dest="include_tests",
        action="store_true",
        help=(
            "DISCOVERY: walk test and fixture directories too. Off by default. "
            "Distinct from --score-tests, which decides whether what is found there "
            "counts against the score."
        ),
    )
    a.add_argument(
        "--no-env",
        action="store_true",
        help="Skip scanning the local Python runtime and installed packages",
    )
    a.add_argument(
        "--config",
        help="Path to pqaudit.toml configuration file (auto-detected if present)",
    )
    a.add_argument(
        "--data-lifetime",
        type=float,
        default=None,
        help="Years data must remain confidential (Mosca's X, default: 5 or pqaudit.toml value)",
    )
    a.add_argument(
        "--horizon",
        type=float,
        default=None,
        help="Planning horizon in years (Mosca's Z, default: pqaudit.toml value, or the years left until 2035)",
    )
    _add_rules_option(a)
    a.add_argument("--timeout", type=float, default=5.0, help="TLS probe timeout in seconds")
    a.add_argument(
        "--format",
        choices=("text", "markdown", "json", "cbom", "sarif", "html"),
        default="text",
        help="Report output format (text, markdown, json, cbom, sarif, html)",
    )
    a.add_argument("--output", help="Optional path to write the rendered report")
    _add_cbom_spec(a)
    a.add_argument("--badge", help="Optional path to write a Shields-style readiness SVG badge")
    a.add_argument(
        "--baseline",
        help="Earlier JSON report of the same target: --fail-on and --policy then only count what is new",
    )
    a.add_argument(
        "--fail-on",
        type=str.lower,
        choices=("p0", "p1", "p2", "p3"),
        help="Exit with code 2 if any finding meets or exceeds this priority (for CI)",
    )

    d = sub.add_parser(
        "diff",
        help="Compare two JSON audit snapshots to track remediation burn-down",
    )
    d.add_argument("baseline", help="Path to earlier JSON audit report")
    d.add_argument("current", help="Path to newer JSON audit report")
    d.add_argument(
        "--format",
        choices=("text", "markdown", "json"),
        default="text",
        help="Diff output format",
    )
    d.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="Exit with code 2 if new or worsened actionable findings are detected",
    )

    i = sub.add_parser(
        "init",
        help="Create a starter pqaudit.toml tailored to your organisation type",
    )
    i.add_argument(
        "--profile",
        choices=tuple(sorted(STARTER_PROFILES)),
        default="default",
        help="Sector preset for data confidentiality lifetimes",
    )
    i.add_argument("--output", default="pqaudit.toml", help="Output path (default: pqaudit.toml)")
    i.add_argument("--force", action="store_true", help="Overwrite existing pqaudit.toml")

    st = sub.add_parser(
        "standards",
        help="Display latest NIST, NSA CNSA 2.0, IETF, and international PQC recommendations",
    )
    st.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format",
    )

    mcp = sub.add_parser(
        "mcp",
        help="Run zero-dependency Model Context Protocol (MCP) JSON-RPC server over stdio",
    )
    mcp.add_argument(
        "--root",
        action="append",
        default=[],
        metavar="FOLDER",
        help="Also let the file tools read this folder (repeatable). The folder the server is "
        "started in is always included, unless that is the root of the disk",
    )
    mcp.add_argument(
        "--allow-private",
        action="store_true",
        help="Let probe_tls and probe_ssh reach loopback, private, link-local and metadata addresses",
    )

    es = sub.add_parser(
        "enrich-sbom",
        help="Ingest a CycloneDX or SPDX JSON SBOM and emit a PQC-enriched CycloneDX 1.6 CBOM",
    )
    es.add_argument("sbom", help="Path to CycloneDX or SPDX JSON SBOM file")
    es.add_argument(
        "--data-lifetime",
        type=float,
        default=5.0,
        help="Years data must remain confidential (Mosca's X, default: 5)",
    )
    es.add_argument(
        "--horizon",
        type=float,
        default=None,
        help="Planning horizon in years (Mosca's Z, default: the years left until 2035)",
    )
    es.add_argument(
        "--format",
        choices=("cbom", "json", "markdown", "text", "sarif", "html"),
        default="cbom",
        help="Output format (default: cbom)",
    )
    es.add_argument("--output", help="Optional path to write the enriched report")
    _add_cbom_spec(es)
    es.add_argument(
        "--policy",
        help="Compliance policy pack to enforce on enriched findings",
    )
    es.add_argument(
        "--fail-on",
        type=str.lower,
        choices=("p0", "p1", "p2", "p3"),
        help="Exit with code 2 if any finding meets or exceeds this priority (for CI)",
    )

    pc = sub.add_parser(
        "pcap",
        help="Passively inspect a .pcap or .pcapng packet capture offline for TLS and SSH handshakes",
    )
    pc.add_argument("capture", help="Path to .pcap or .pcapng capture file")
    pc.add_argument(
        "--data-lifetime",
        type=float,
        default=5.0,
        help="Years data must remain confidential (Mosca's X, default: 5)",
    )
    pc.add_argument(
        "--horizon",
        type=float,
        default=None,
        help="Planning horizon in years (Mosca's Z, default: the years left until 2035)",
    )
    pc.add_argument(
        "--policy",
        help="Compliance policy pack to enforce on passively observed handshakes",
    )
    pc.add_argument(
        "--format",
        choices=("text", "markdown", "json", "cbom", "sarif", "html"),
        default="text",
        help="Report output format (default: text)",
    )
    pc.add_argument("--output", help="Optional path to write the PCAP audit report")
    _add_cbom_spec(pc)
    pc.add_argument(
        "--fail-on",
        type=str.lower,
        choices=("p0", "p1", "p2", "p3"),
        help="Exit with code 2 if any finding meets or exceeds this priority (for CI)",
    )
    pc.add_argument(
        "--require-pq-kex",
        action="store_true",
        help="Exit with code 2 if any captured TLS or SSH flow lacks hybrid/pure PQC KEX",
    )
    pc.add_argument(
        "--require-mlkem",
        action="store_true",
        help="Stricter form of --require-pq-kex: captured SSH flows must offer FIPS 203 ML-KEM",
    )

    pol = sub.add_parser(
        "policies",
        help="List built-in post-quantum compliance policy packs",
    )
    pol.add_argument("--format", choices=("text", "json"), default="text", help="Output format")

    agg = sub.add_parser(
        "aggregate",
        help="Merge multiple JSON audit snapshots or CBOMs into an org-wide portfolio dashboard",
    )
    agg.add_argument(
        "reports",
        nargs="+",
        help="Paths to pqaudit JSON reports, CBOM files, or directories containing *.json snapshots",
    )
    agg.add_argument(
        "--baseline",
        help="Optional previous portfolio JSON file to compute cross-repo burn-down trends",
    )
    agg.add_argument(
        "--format",
        choices=("text", "markdown", "json", "cbom", "html"),
        default="text",
        help="Portfolio output format (default: text)",
    )
    agg.add_argument("--output", help="Optional path to write the portfolio report")
    _add_cbom_spec(agg)
    agg.add_argument(
        "--fail-on",
        type=str.lower,
        choices=("p0", "p1", "p2", "p3"),
        help="Exit with code 2 if any aggregated finding meets or exceeds this priority",
    )

    rem = sub.add_parser(
        "remediate",
        help="Show or safely apply fixes for nginx, Caddy, Apache, HAProxy, OpenSSH, PostgreSQL, Envoy, "
        "Terraform and CloudFormation",
    )
    rem.add_argument("path", help="Config file or directory to inspect for TLS/SSH remediation patches")
    rem.add_argument(
        "--apply",
        action="store_true",
        help="Write the patches, let the installed server test each file, and put back any it refuses "
        "(default: only show the changes)",
    )
    tested = rem.add_mutually_exclusive_group()
    tested.add_argument(
        "--test",
        action="store_true",
        help="With --apply: also test files outside the server's own config folder. A config can load code, "
        "so use this only for files you trust",
    )
    tested.add_argument(
        "--no-test",
        action="store_true",
        help="With --apply: write the patches without asking the server",
    )
    rem.add_argument(
        "--require-test",
        action="store_true",
        help="With --apply: leave a file alone when no server here can test it",
    )
    rem.add_argument(
        "--no-backup",
        action="store_true",
        help="When --apply is set, skip writing .bak backup files",
    )
    rem.add_argument(
        "--format",
        choices=("diff", "text", "json"),
        default="diff",
        help="Output format (default: diff)",
    )
    rem.add_argument("--output", help="Optional path to write the patch output")

    chk = sub.add_parser(
        "check-rules",
        help="Check detection rule files: every rule is run on its own examples",
    )
    chk.add_argument("files", nargs="+", metavar="FILE", help="JSON rule file")

    ver = sub.add_parser(
        "verify-fix",
        help="Check that a fix worked: scan the changed file again, or probe the server again",
    )
    ver.add_argument("--path", action="append", default=[], help="Changed file or folder to scan again (repeatable)")
    ver.add_argument(
        "--host",
        action="append",
        default=[],
        help="Server to probe again: example.com, example.com:8443 or ssh://example.com:22 (repeatable)",
    )
    ver.add_argument(
        "--baseline",
        metavar="REPORT",
        help="Earlier JSON audit report. Its findings for each --path have to be gone",
    )
    ver.add_argument("--primitive", help="With --path: look only at this algorithm, such as sha-1")
    ver.add_argument("--timeout", type=float, default=5.0, help="Probe timeout in seconds (default: 5)")
    ver.add_argument("--format", choices=("text", "json"), default="text", help="Output format")

    args = parser.parse_args(argv)

    if args.command == "classify":
        return _run_classify(args)
    if args.command == "scan":
        return _run_scan(args)
    if args.command == "audit":
        return _run_audit(args)
    if args.command == "diff":
        return _run_diff(args)
    if args.command == "init":
        return _run_init(args)
    if args.command == "standards":
        return _run_standards(args)
    if args.command == "mcp":
        try:
            return serve_mcp_stdio(roots=args.root, allow_private=args.allow_private)
        except ValueError as exc:
            print(f"mcp: {exc}", file=sys.stderr)
            return 2
    if args.command == "enrich-sbom":
        return _run_enrich_sbom(args)
    if args.command == "pcap":
        return _run_pcap(args)
    if args.command == "policies":
        return _run_policies(args)
    if args.command == "aggregate":
        return _run_aggregate(args)
    if args.command == "remediate":
        return _run_remediate(args)
    if args.command == "check-rules":
        return _run_check_rules(args)
    if args.command == "verify-fix":
        return _run_verify_fix(args)

    return 1
