"""Zero-dependency Model Context Protocol (MCP) server over stdio (JSON-RPC 2.0).

Exposes pqaudit capabilities directly to AI coding agents and IDEs (Antigravity,
Claude Desktop, Cursor, VS Code Copilot) using only the Python standard library.
"""

from __future__ import annotations

import json
import sys
from typing import Any, TextIO

from . import ORGANIZATION, __version__
from .aggregate import aggregate_report_files
from .classify import classify, list_primitives
from .filescan import scan_path
from .inventory import SuppressedFinding
from .pcap import audit_pcap_file
from .policy import evaluate_policy, list_policies
from .remediate import generate_remediation_patches
from .report import AuditReport, render_agent_json
from .risk import build_remediation_plan, filter_plan_by_confidence
from .sbom import enrich_sbom_file
from .scan import discover_environment, scan_environment
from .ssh import discover_ssh_endpoint
from .standards import AUTHORITATIVE_STANDARDS, STANDARDS_LAST_REVIEWED
from .tls import discover_tls_endpoint


MCP_PROTOCOL_VERSION = "2024-11-05"

# Revisions of the MCP specification whose initialize, tools/list and tools/call
# shapes this server implements. initialize echoes the client's version when it
# appears here, and answers with MCP_PROTOCOL_VERSION otherwise so the client can
# decide whether to continue. It previously echoed whatever string arrived, which
# claimed support for revisions this server has never been built against.
SUPPORTED_MCP_PROTOCOL_VERSIONS: frozenset[str] = frozenset(
    {"2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"}
)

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
            "and return the 0-100 Readiness Score, summary counts, and Mosca HNDL remediation plan."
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
                    "description": "Estimated years Z to a CRQC (default 10)",
                    "default": 10.0,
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
                    "description": "Optional compliance policy pack (e.g. nist-ir-8547, cnsa-2.0, eu-pqc, uk-ncsc, omb-m-23-02, hyperscaler-2029)",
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
            "Probe a live HTTPS/TLS or mail STARTTLS endpoint (e.g. 'cloudflare.com', "
            "'smtp://mail.example.com:587', 'imap://mail.example.com:143') using a raw TLS 1.3 "
            "hybrid ML-KEM ClientHello to detect X25519MLKEM768 support, middlebox intolerance, "
            "server/CDN hint, and X.509 certificate metadata."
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
                    "description": "Connection timeout in seconds (default 5.0)",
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
            "sntrup761x25519-sha512), host keys, ciphers, and MACs."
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
                    "description": "Connection timeout in seconds (default 5.0)",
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
            "to discover cryptography directly from source, configs, certificates and keys."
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
                    "description": "Estimated years Z to a CRQC, the second term of Mosca's inequality (default 10)",
                    "default": 10.0,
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
            "already captured; use probe_tls or probe_ssh to interrogate a live endpoint instead."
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
                    "description": "Estimated years Z to a CRQC, the second term of Mosca's inequality (default 10)",
                    "default": 10.0,
                },
                "policy": {
                    "type": "string",
                    "description": "Optional compliance policy pack to grade the findings against (e.g. nist-ir-8547, cnsa-2.0, eu-pqc, uk-ncsc, omb-m-23-02, hyperscaler-2029); adds a policy_evaluation section to the report",
                },
            },
            "required": ["pcap_path"],
        },
    },
    {
        "name": "list_compliance_policies",
        "description": (
            "List built-in post-quantum compliance policy packs (NIST IR 8547, NSA CNSA 2.0, "
            "US OMB M-23-02, EU PQC Roadmap, UK NCSC, and 2029 Hyperscaler Readiness)."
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
            "(sshd_config) and PostgreSQL (postgresql.conf) configurations onto hybrid "
            "post-quantum key exchange: X25519MLKEM768 for TLS groups, and "
            "mlkem768x25519-sha256 with sntrup761x25519-sha512 for SSH KEX. Dry run only, "
            "nothing on disk is modified. Returns a patch count and one diff per recognised "
            "config file, for review before the change is applied by hand."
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
        "name": "aggregate_portfolio",
        "description": (
            "Merge multiple pqaudit JSON audit reports or CycloneDX 1.6 CBOM files into a unified "
            "organization-wide PQC portfolio summary and optional burn-down trend."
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


def _call_tool(name: str, arguments: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """Execute one MCP tool call and return (payload, is_error)."""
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
            data_lifetime = float(arguments.get("data_lifetime_years", 5.0))
            horizon = float(arguments.get("quantum_horizon_years", 10.0))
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
                plan=plan,
                scanned_paths=(path,),
                suppressed_findings=tuple(suppressed),
                org_profile=org_profile,
                target_type=target_type,
            )
            policy_arg = str(arguments.get("policy", "")).strip()
            if policy_arg:
                pe = evaluate_policy(report, policy_id=policy_arg)
                report = AuditReport(
                    environment=report.environment,
                    data_lifetime_years=report.data_lifetime_years,
                    quantum_horizon_years=report.quantum_horizon_years,
                    plan=report.plan,
                    scanned_paths=report.scanned_paths,
                    suppressed_findings=report.suppressed_findings,
                    policy_evaluation=pe,
                    org_profile=report.org_profile,
                    target_type=report.target_type,
                )
            return (report.to_dict(), False)

        if name == "probe_tls":
            target = str(arguments.get("target", "")).strip()
            if not target:
                return ({"error": "target is required"}, True)
            timeout = float(arguments.get("timeout", 5.0))
            probe, items = discover_tls_endpoint(target, timeout=timeout)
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
            timeout = float(arguments.get("timeout", 5.0))
            probe, items = discover_ssh_endpoint(target, timeout=timeout)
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
            report = enrich_sbom_file(
                sbom_path,
                data_lifetime_years=float(arguments.get("data_lifetime_years", 5.0)),
                quantum_horizon_years=float(arguments.get("quantum_horizon_years", 10.0)),
            )
            return (report.to_dict(), False)

        if name == "analyze_pcap":
            pcap_path = str(arguments.get("pcap_path", "")).strip()
            if not pcap_path:
                return ({"error": "pcap_path is required"}, True)
            analysis, report = audit_pcap_file(
                pcap_path,
                data_lifetime_years=float(arguments.get("data_lifetime_years", 5.0)),
                quantum_horizon_years=float(arguments.get("quantum_horizon_years", 10.0)),
            )
            policy_arg = str(arguments.get("policy", "")).strip()
            if policy_arg:
                pe = evaluate_policy(report, policy_id=policy_arg)
                report = AuditReport(
                    environment=report.environment,
                    data_lifetime_years=report.data_lifetime_years,
                    quantum_horizon_years=report.quantum_horizon_years,
                    plan=report.plan,
                    scanned_paths=report.scanned_paths,
                    policy_evaluation=pe,
                )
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
            patches = generate_remediation_patches(path)
            return (
                {"path": path, "patch_count": len(patches), "patches": [p.to_dict() for p in patches]},
                False,
            )

        if name == "aggregate_portfolio":
            paths = arguments.get("paths") or []
            if not isinstance(paths, list) or not paths:
                return ({"error": "paths must be a non-empty list"}, True)
            baseline_path = str(arguments.get("baseline_path", "")).strip() or None
            portfolio = aggregate_report_files([str(p) for p in paths], baseline_path=baseline_path)
            return (portfolio.to_dict(), False)

        return ({"error": f"Unknown tool: {name}"}, True)
    except Exception as exc:
        return ({"error": str(exc)}, True)


def handle_mcp_request(request: dict[str, Any]) -> dict[str, Any] | None:
    """Handle one decoded JSON-RPC 2.0 MCP message and return a response dict (or None for notifications)."""
    req_id = request.get("id")
    method = request.get("method", "")
    params = request.get("params") or {}

    if method == "notifications/initialized" or (req_id is None and method.startswith("notifications/")):
        return None

    if method == "initialize":
        requested = params.get("protocolVersion")
        negotiated = (
            requested if requested in SUPPORTED_MCP_PROTOCOL_VERSIONS else MCP_PROTOCOL_VERSION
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
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "arguments must be an object"},
            }
        payload, is_error = _call_tool(tool_name, arguments)
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                "isError": is_error,
            },
        }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_mcp_stdio(
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
) -> int:
    """Run the line-delimited JSON-RPC 2.0 MCP server loop over stdio."""
    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout

    for raw_line in in_stream:
        line = raw_line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except json.JSONDecodeError as exc:
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            out_stream.write(json.dumps(err) + "\n")
            out_stream.flush()
            continue

        if not isinstance(request, dict):
            continue
        response = handle_mcp_request(request)
        if response is not None:
            out_stream.write(json.dumps(response) + "\n")
            out_stream.flush()

    return 0
