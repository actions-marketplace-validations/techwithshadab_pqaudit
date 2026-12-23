"""Zero-dependency Model Context Protocol (MCP) server over stdio (JSON-RPC 2.0).

Exposes pqaudit capabilities directly to AI coding agents and IDEs (Antigravity,
Claude Desktop, Cursor, VS Code Copilot) using only the Python standard library.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import replace
import json
from pathlib import Path
import sys
from typing import Any, TextIO

from . import ORGANIZATION, __version__
from .aggregate import aggregate_report_files
from .classify import classify, list_primitives
from .diff import load_report
from .filescan import scan_path
from .inventory import DiscoveryItem, SuppressedFinding
from .mcpguard import MCPAccess
from .pcap import audit_pcap_file
from .policy import COMPLIANCE_POLICIES, evaluate_policy, list_policies, resolve_policy_id
from .remediate import generate_manual_steps, generate_remediation_patches
from .report import AuditReport
from .risk import build_remediation_plan, filter_plan_by_confidence, resolve_horizon
from .sbom import enrich_sbom_file
from .scan import discover_environment, scan_environment
from .ssh import SSHProbeResult, discover_ssh_endpoint, parse_ssh_target
from .standards import AUTHORITATIVE_STANDARDS, STANDARDS_LAST_REVIEWED
from .tls import TLSProbeResult, discover_tls_endpoint, parse_endpoint_target
from .verify import verify_host, verify_path


# Revisions of the MCP specification whose initialize, tools/list and tools/call
# shapes this server implements. initialize echoes the client's version when it
# appears here, and answers with the newest one otherwise, as the specification
# asks, so the client can decide whether to continue.
SUPPORTED_MCP_PROTOCOL_VERSIONS: frozenset[str] = frozenset(
    {"2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"}
)
MCP_PROTOCOL_VERSION = max(SUPPORTED_MCP_PROTOCOL_VERSIONS)

_POLICY_IDS = ", ".join(COMPLIANCE_POLICIES)
_FILE_LIMIT = "Reads only inside the folder the server was started in and any --root folder it was given."
_HOST_LIMIT = (
    "Private, loopback, link-local and cloud metadata addresses are refused unless the server "
    "was started with --allow-private."
)
_MAX_TIMEOUT_SECONDS = 30.0
_MAX_TARGETS = 10

MCP_TOOLS: tuple[dict[str, Any], ...] = (
    {
        "name": "classify_primitive",
        "description": (
            "Classify a cryptographic primitive (e.g. rsa-2048, ecdsa, aes-128, ml-kem-768, "
            "x25519mlkem768, lms) against NIST FIPS 203/204/205, NIST IR 8547, and NSA CNSA 2.0."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "primitive": {
                    "type": "string",
                    "description": "Algorithm or primitive name (e.g. 'rsa-2048', 'secp256k1', 'ml-kem-1024')",
                }
            },
            "required": ["primitive"],
        },
    },
    {
        "name": "audit_path",
        "description": (
            "Run a post-quantum readiness audit on a local file or directory (11 languages, "
            "IaC, Dockerfiles, 9 dependency manifests, 6 server/DB configs, X.509/SSH/PKCS#8 keys) "
            "and return the 0-100 Readiness Score, summary counts, and Mosca HNDL remediation plan. "
            + _FILE_LIMIT
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Local file or directory path to audit"},
                "data_lifetime_years": {
                    "type": "number",
                    "description": "Data confidentiality lifetime X in years (default 5)",
                    "default": 5.0,
                },
                "quantum_horizon_years": {
                    "type": "number",
                    "description": "Planning horizon Z in years, the right-hand side of Mosca's inequality (default: the years left until 2035, when NIST IR 8547 stops allowing RSA, ECC and DH)",
                },
                "include_tests": {
                    "type": "boolean",
                    "description": "Include test/fixture directories (default false)",
                    "default": False,
                },
                "include_env": {
                    "type": "boolean",
                    "description": "Include local Python/OpenSSL runtime packages (default false)",
                    "default": False,
                },
                "policy": {
                    "type": "string",
                    "description": f"Optional compliance policy pack, one of: {_POLICY_IDS}",
                },
                "org_profile": {
                    "type": "string",
                    "description": "Optional org profile (startup, smb, enterprise, regulated-fin-health, gov-defense)",
                    "default": "smb",
                },
                "target_type": {
                    "type": "string",
                    "description": "Optional opt-in target type (app, library, protocol, infra, ai-agent)",
                    "default": "app",
                },
                "min_confidence": {
                    "type": "string",
                    "description": "Optional minimum discovery confidence filter (high, medium, low)",
                },
            },
            "required": ["path"],
        },
    },
    {
        "name": "probe_tls",
        "description": (
            "Probe a live TLS endpoint (e.g. 'cloudflare.com', 'h3://cloudflare.com' for HTTP/3 over QUIC, "
            "'smtp://mail.example.com:587', 'postgres://db.example.com', also imap, pop3, mysql, ldap and doq) "
            "using a raw TLS 1.3 hybrid ML-KEM ClientHello. Reports the key exchange group the server picks, whether it "
            "supports a hybrid group it did not pick (pq_status: negotiated, supported_not_preferred, "
            "not_found, blocked or unknown), whether the certificate is trusted, the server/CDN hint, "
            "and X.509 certificate metadata. " + _HOST_LIMIT
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "Target host[:port] or scheme://host[:port]",
                },
                "timeout": {
                    "type": "number",
                    "description": "Timeout in seconds for each connection attempt (default 5, at most 30)",
                    "default": 5.0,
                },
            },
            "required": ["target"],
        },
    },
    {
        "name": "probe_ssh",
        "description": (
            "Probe a live SSHv2 server's banner and RFC 4253 SSH_MSG_KEXINIT algorithm list "
            "(without attempting login) to verify hybrid post-quantum KEX (mlkem768x25519-sha256, "
            "sntrup761x25519-sha512), host keys, ciphers, and MACs. " + _HOST_LIMIT
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "SSH target host[:port] or ssh://host[:port]",
                },
                "timeout": {
                    "type": "number",
                    "description": "Timeout in seconds for each connection attempt (default 5, at most 30)",
                    "default": 5.0,
                },
            },
            "required": ["target"],
        },
    },
    {
        "name": "list_pqc_standards",
        "description": (
            "Return the living registry of authoritative NIST, NSA CNSA 2.0, IETF, UK NCSC, "
            "German BSI, and French ANSSI post-quantum cryptography standards and transition timelines."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
    {
        "name": "enrich_sbom",
        "description": (
            "Score the components of an existing CycloneDX or SPDX JSON SBOM for post-quantum "
            "exposure. Returns the same report shape as audit_path: 0-100 Readiness Score, "
            "Mosca HNDL risk ratings, summary counts by priority, and a remediation plan. "
            "Use this when a build system has already produced an SBOM; use audit_path instead "
            "to discover cryptography directly from source, configs, certificates and keys. " + _FILE_LIMIT
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "sbom_path": {
                    "type": "string",
                    "description": "Path to an existing CycloneDX or SPDX JSON SBOM file (e.g. 'build/bom.json')",
                },
                "data_lifetime_years": {
                    "type": "number",
                    "description": "Data confidentiality lifetime X in years, the first term of Mosca's inequality (default 5)",
                    "default": 5.0,
                },
                "quantum_horizon_years": {
                    "type": "number",
                    "description": "Planning horizon Z in years, the right-hand side of Mosca's inequality (default: the years left until 2035, when NIST IR 8547 stops allowing RSA, ECC and DH)",
                },
            },
            "required": ["sbom_path"],
        },
    },
    {
        "name": "analyze_pcap",
        "description": (
            "Inspect a local .pcap or .pcapng capture offline for TLS "
            "ClientHello/ServerHello/Certificate and SSHv2 KEXINIT handshakes. Entirely passive: "
            "the file is read, no traffic is sent and no host is contacted. Returns the standard "
            "audit report plus a 'pcap' section carrying the capture format, packet count, and the "
            "cryptographic parameters of each TLS and SSH flow observed. Use this for traffic "
            "already captured; use probe_tls or probe_ssh to interrogate a live endpoint instead. " + _FILE_LIMIT
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "pcap_path": {
                    "type": "string",
                    "description": "Path to a local .pcap or .pcapng capture file",
                },
                "data_lifetime_years": {
                    "type": "number",
                    "description": "Data confidentiality lifetime X in years, the first term of Mosca's inequality (default 5)",
                    "default": 5.0,
                },
                "quantum_horizon_years": {
                    "type": "number",
                    "description": "Planning horizon Z in years, the right-hand side of Mosca's inequality (default: the years left until 2035, when NIST IR 8547 stops allowing RSA, ECC and DH)",
                },
                "policy": {
                    "type": "string",
                    "description": f"Optional compliance policy pack to grade the findings against, one of: {_POLICY_IDS}; adds a policy_evaluation section to the report",
                },
            },
            "required": ["pcap_path"],
        },
    },
    {
        "name": "list_compliance_policies",
        "description": (
            "List the built-in post-quantum compliance policy packs with their authority, deadline "
            f"and rules: {_POLICY_IDS}."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
    {
        "name": "generate_remediation_patches",
        "description": (
            "Produce unified diff patches that move Nginx, Caddy, Apache, HAProxy, OpenSSH "
            "(sshd_config), PostgreSQL (postgresql.conf) and Envoy configurations, and AWS and Google "
            "load balancers in Terraform or CloudFormation, onto hybrid post-quantum key exchange: "
            "X25519MLKEM768 for TLS groups, and mlkem768x25519-sha256 with sntrup761x25519-sha512 for "
            "SSH KEX. Dry run only, nothing on disk is modified. Returns a patch count, one diff per "
            "recognised config file with the software version it needs, and manual_steps for the fixes "
            "that would replace a key or need a decision, such as an ML-DSA certificate in cert-manager. "
            "After a change is made, call verify_fix. " + _FILE_LIMIT
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "A config file, or a directory walked recursively for recognised server and database configs (dotfiles, node_modules, __pycache__, .git, symlinks and files over 2 MB are skipped)",
                },
            },
            "required": ["path"],
        },
    },
    {
        "name": "verify_fix",
        "description": (
            "Check that a fix worked. Give `path` to scan a changed file or folder again, or `target` to "
            "probe a TLS or SSH server again. Returns status fixed, not_fixed or not_checked, with the "
            "findings still open, those gone since an earlier report, and for a server the one reason it "
            "still has no hybrid key exchange. not_checked means the check could not be made and says why: "
            "do not report it as fixed. Changes nothing. " + _FILE_LIMIT + " " + _HOST_LIMIT
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "The changed file or folder. Give this or target, not both"},
                "target": {
                    "type": "string",
                    "description": "The server: host[:port] for TLS, or ssh://host[:port]. Give this or path, not both",
                },
                "primitive": {
                    "type": "string",
                    "description": "With path: look only at this algorithm, such as sha-1 or rsa",
                },
                "baseline_path": {
                    "type": "string",
                    "description": "With path: an earlier JSON audit report whose findings for this path have to be gone",
                },
                "timeout": {
                    "type": "number",
                    "description": "With target: timeout in seconds for each connection attempt (default 5, at most 30)",
                    "default": 5.0,
                },
            },
        },
    },
    {
        "name": "evaluate_policy",
        "description": (
            "Test a folder, a file or live servers against one compliance policy pack. Returns pass or fail "
            "for the pack, and for every rule: pass, fail, warn or not_checked, what the rule asks, the "
            "document it comes from with its link, and whether the document asks for it (basis: policy) or "
            "pqaudit adds it to every pack (basis: pqaudit). Also lists each violation with its place. "
            + _FILE_LIMIT + " " + _HOST_LIMIT
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "policy": {"type": "string", "description": f"The policy pack, one of: {_POLICY_IDS}"},
                "path": {"type": "string", "description": "A file or folder to test"},
                "targets": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Servers to test: host[:port] for TLS, or ssh://host[:port], at most 10",
                },
                "timeout": {
                    "type": "number",
                    "description": "Timeout in seconds for each connection attempt (default 5, at most 30)",
                    "default": 5.0,
                },
            },
            "required": ["policy"],
        },
    },
    {
        "name": "aggregate_portfolio",
        "description": (
            "Merge multiple pqaudit JSON audit reports or CycloneDX 1.6 CBOM files into a unified "
            "organization-wide PQC portfolio summary and optional burn-down trend. " + _FILE_LIMIT
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "List of report JSON files or directories",
                },
                "baseline_path": {
                    "type": "string",
                    "description": "Optional prior portfolio JSON for trend delta",
                },
            },
            "required": ["paths"],
        },
    },
)


def _timeout(arguments: dict[str, Any]) -> float:
    return min(float(arguments.get("timeout", 5.0)), _MAX_TIMEOUT_SECONDS)


def _optional_number(arguments: dict[str, Any], name: str) -> float | None:
    value = arguments.get(name)
    return None if value is None else float(value)


def _policy_report(arguments: dict[str, Any], access: MCPAccess | None) -> AuditReport:
    """Audit what evaluate_policy was given: a path, servers, or both."""
    path = str(arguments.get("path", "")).strip()
    targets = arguments.get("targets") or []
    if not isinstance(targets, list) or not (path or targets):
        raise ValueError("give a path, a list of targets, or both")
    if len(targets) > _MAX_TARGETS:
        raise ValueError(f"at most {_MAX_TARGETS} targets in one call")
    items: list[DiscoveryItem] = []
    if path:
        if access is not None:
            access.check_path(path)
        items.extend(scan_path(path))
    tls_probes: list[TLSProbeResult] = []
    ssh_probes: list[SSHProbeResult] = []
    for target in map(str, targets):
        if target.strip().lower().startswith("ssh://"):
            host, port = parse_ssh_target(target)
            addresses = None if access is None else access.check_host(host, port)
            ssh_probe, found = discover_ssh_endpoint(target, timeout=_timeout(arguments), addresses=addresses)
            ssh_probes.append(ssh_probe)
        else:
            host, port, _ = parse_endpoint_target(target)
            addresses = None if access is None else access.check_host(host, port)
            tls_probe, found = discover_tls_endpoint(target, timeout=_timeout(arguments), addresses=addresses)
            tls_probes.append(tls_probe)
        items.extend(found)
    horizon, reason = resolve_horizon(None)
    return AuditReport(
        environment=scan_environment(),
        data_lifetime_years=5.0,
        quantum_horizon_years=horizon,
        horizon_reason=reason,
        plan=build_remediation_plan(items, quantum_horizon_years=horizon),
        scanned_paths=(path,) if path else (),
        tls_probes=tuple(tls_probes),
        ssh_probes=tuple(ssh_probes),
    )


def _portfolio_files(paths: list[Any], access: MCPAccess) -> list[str]:
    """Expand folders to their JSON files, checking each one: a file may be a symlink out."""
    files: list[str] = []
    for raw in paths:
        path = Path(access.check_path(str(raw)))
        if path.is_dir():
            files.extend(access.check_path(str(found)) for found in sorted(path.glob("*.json")))
        else:
            files.append(str(path))
    return files


def _call_tool(
    name: str,
    arguments: dict[str, Any],
    access: MCPAccess | None = None,
) -> tuple[dict[str, Any], bool]:
    """Execute one MCP tool call and return (payload, is_error)."""

    def allowed(path: str) -> str:
        return path if access is None else access.check_path(path)

    try:
        if name == "classify_primitive":
            prim = str(arguments.get("primitive", "")).strip()
            if not prim:
                return ({"error": "primitive is required", "supported": list(list_primitives())}, True)
            return (classify(prim).to_dict(), False)

        if name == "audit_path":
            path = str(arguments.get("path", "")).strip()
            if not path:
                return ({"error": "path is required"}, True)
            allowed(path)
            data_lifetime = float(arguments.get("data_lifetime_years", 5.0))
            given = _optional_number(arguments, "quantum_horizon_years")
            horizon, horizon_reason = resolve_horizon(given)
            include_tests = bool(arguments.get("include_tests", False))
            include_env = bool(arguments.get("include_env", False))
            org_profile = str(arguments.get("org_profile", "smb")).strip() or "smb"
            target_type = str(arguments.get("target_type", "app")).strip() or "app"
            min_conf = str(arguments.get("min_confidence", "")).strip() or None

            suppressed: list[SuppressedFinding] = []
            discoveries = list(scan_path(path, include_tests=include_tests, suppressed_out=suppressed))
            if include_env:
                discoveries.extend(discover_environment())
            plan = build_remediation_plan(
                discoveries,
                data_lifetime_years=data_lifetime,
                quantum_horizon_years=horizon,
                org_profile=org_profile,
                target_type=target_type,
            )
            if min_conf:
                plan = filter_plan_by_confidence(plan, min_conf)
            report = AuditReport(
                environment=scan_environment(),
                data_lifetime_years=data_lifetime,
                quantum_horizon_years=horizon,
                horizon_reason=horizon_reason,
                plan=plan,
                scanned_paths=(path,),
                suppressed_findings=tuple(suppressed),
                org_profile=org_profile,
                target_type=target_type,
            )
            policy_arg = str(arguments.get("policy", "")).strip()
            if policy_arg:
                report = replace(report, policy_evaluation=evaluate_policy(report, policy_id=policy_arg))
            return (report.to_dict(), False)

        if name == "probe_tls":
            target = str(arguments.get("target", "")).strip()
            if not target:
                return ({"error": "target is required"}, True)
            host, port, _ = parse_endpoint_target(target)
            addresses = None if access is None else access.check_host(host, port)
            probe, items = discover_tls_endpoint(target, timeout=_timeout(arguments), addresses=addresses)
            return (
                {
                    "probe": probe.to_dict(),
                    "discoveries": [item.to_dict() for item in items],
                },
                bool(probe.error),
            )

        if name == "probe_ssh":
            target = str(arguments.get("target", "")).strip()
            if not target:
                return ({"error": "target is required"}, True)
            host, port = parse_ssh_target(target)
            addresses = None if access is None else access.check_host(host, port)
            probe, items = discover_ssh_endpoint(target, timeout=_timeout(arguments), addresses=addresses)
            return (
                {
                    "probe": probe.to_dict(),
                    "discoveries": [item.to_dict() for item in items],
                },
                bool(probe.error),
            )

        if name == "list_pqc_standards":
            return (
                {
                    "last_reviewed": STANDARDS_LAST_REVIEWED,
                    "standards": [s.to_dict() for s in AUTHORITATIVE_STANDARDS],
                },
                False,
            )

        if name == "enrich_sbom":
            sbom_path = str(arguments.get("sbom_path", "")).strip()
            if not sbom_path:
                return ({"error": "sbom_path is required"}, True)
            allowed(sbom_path)
            report = enrich_sbom_file(
                sbom_path,
                data_lifetime_years=float(arguments.get("data_lifetime_years", 5.0)),
                quantum_horizon_years=_optional_number(arguments, "quantum_horizon_years"),
            )
            return (report.to_dict(), False)

        if name == "analyze_pcap":
            pcap_path = str(arguments.get("pcap_path", "")).strip()
            if not pcap_path:
                return ({"error": "pcap_path is required"}, True)
            allowed(pcap_path)
            analysis, report = audit_pcap_file(
                pcap_path,
                data_lifetime_years=float(arguments.get("data_lifetime_years", 5.0)),
                quantum_horizon_years=_optional_number(arguments, "quantum_horizon_years"),
            )
            policy_arg = str(arguments.get("policy", "")).strip()
            if policy_arg:
                report = replace(report, policy_evaluation=evaluate_policy(report, policy_id=policy_arg))
            payload = report.to_dict()
            payload["pcap"] = {
                "capture_format": analysis.capture_format,
                "packet_count": analysis.packet_count,
                "tls_flows": [f.to_dict() for f in analysis.tls_flows],
                "ssh_flows": [f.to_dict() for f in analysis.ssh_flows],
            }
            return (payload, False)

        if name == "list_compliance_policies":
            return ({"policies": list(list_policies())}, False)

        if name == "generate_remediation_patches":
            path = str(arguments.get("path", "")).strip()
            if not path:
                return ({"error": "path is required"}, True)
            allowed(path)
            patches = generate_remediation_patches(path)
            return (
                {
                    "path": path,
                    "patch_count": len(patches),
                    "patches": [p.to_dict() for p in patches],
                    "manual_steps": [step.to_dict() for step in generate_manual_steps(path)],
                },
                False,
            )

        if name == "verify_fix":
            path = str(arguments.get("path", "")).strip()
            target = str(arguments.get("target", "")).strip()
            if bool(path) == bool(target):
                return ({"error": "give either path or target"}, True)
            if path:
                allowed(path)
                earlier = str(arguments.get("baseline_path", "")).strip()
                before = load_report(allowed(earlier)) if earlier else None
                primitive = str(arguments.get("primitive", "")).strip() or None
                within = None if access is None else access.root_of(path)
                return (verify_path(path, primitive=primitive, before=before, within=within).to_dict(), False)
            if target.lower().startswith("ssh://"):
                host, port = parse_ssh_target(target)
            else:
                host, port, _ = parse_endpoint_target(target)
            addresses = None if access is None else access.check_host(host, port)
            return (verify_host(target, timeout=_timeout(arguments), addresses=addresses).to_dict(), False)

        if name == "evaluate_policy":
            policy_id = resolve_policy_id(str(arguments.get("policy", "")))
            report = _policy_report(arguments, access)
            payload = evaluate_policy(report, policy_id=policy_id).to_dict()
            payload["unreachable"] = [
                {"target": f"{p.host}:{p.port}", "error": p.error}
                for p in (*report.tls_probes, *report.ssh_probes)
                if p.error
            ]
            return (payload, False)

        if name == "aggregate_portfolio":
            paths = arguments.get("paths") or []
            if not isinstance(paths, list) or not paths:
                return ({"error": "paths must be a non-empty list"}, True)
            baseline_path = str(arguments.get("baseline_path", "")).strip() or None
            files = [str(p) for p in paths] if access is None else _portfolio_files(paths, access)
            if baseline_path:
                allowed(baseline_path)
            portfolio = aggregate_report_files(files, baseline_path=baseline_path)
            return (portfolio.to_dict(), False)

        return ({"error": f"Unknown tool: {name}"}, True)
    except Exception as exc:
        return ({"error": str(exc)}, True)


def _rpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def handle_mcp_request(
    request: dict[str, Any],
    access: MCPAccess | None = None,
) -> dict[str, Any] | None:
    """Handle one decoded JSON-RPC 2.0 MCP message and return a response dict (or None for notifications).

    access sets which folders and hosts the tools may touch. ``pqaudit mcp`` always
    passes one. Without it nothing is restricted, so pass one when embedding this in
    a server of your own.
    """
    req_id = request.get("id")
    method = request.get("method", "")
    params = request.get("params") or {}
    if not isinstance(method, str):
        return _rpc_error(req_id, -32600, "method must be a string")
    if not isinstance(params, dict):
        return _rpc_error(req_id, -32602, "params must be an object")

    if method == "notifications/initialized" or (req_id is None and method.startswith("notifications/")):
        return None

    if method == "initialize":
        requested = params.get("protocolVersion")
        negotiated = (
            requested
            if isinstance(requested, str) and requested in SUPPORTED_MCP_PROTOCOL_VERSIONS
            else MCP_PROTOCOL_VERSION
        )
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": negotiated,
                "capabilities": {"tools": {}},
                "serverInfo": {
                    "name": "pqaudit",
                    "version": __version__,
                    "organization": ORGANIZATION,
                },
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": list(MCP_TOOLS)}}

    if method == "tools/call":
        tool_name = str(params.get("name", ""))
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            return _rpc_error(req_id, -32602, "arguments must be an object")
        payload, is_error = _call_tool(tool_name, arguments, access)
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                "isError": is_error,
            },
        }

    return _rpc_error(req_id, -32601, f"Method not found: {method}")


def serve_mcp_stdio(
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    *,
    roots: Iterable[str | Path] = (),
    allow_private: bool = False,
) -> int:
    """Run the line-delimited JSON-RPC 2.0 MCP server loop over stdio.

    File tools are limited to the current folder plus roots. Probes refuse private
    networks unless allow_private is set.
    """
    access = MCPAccess.for_server(roots, allow_private=allow_private)
    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout

    for raw_line in in_stream:
        line = raw_line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except (json.JSONDecodeError, RecursionError) as exc:
            err = _rpc_error(None, -32700, f"Parse error: {exc}")
            out_stream.write(json.dumps(err) + "\n")
            out_stream.flush()
            continue

        if not isinstance(request, dict):
            continue
        response = handle_mcp_request(request, access)
        if response is not None:
            out_stream.write(json.dumps(response) + "\n")
            out_stream.flush()

    return 0
