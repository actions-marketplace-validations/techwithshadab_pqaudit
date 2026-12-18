"""pqaudit: post-quantum readiness auditing for small organisations, by PostQuantum Commons."""

__version__ = "1.8.0"
ORGANIZATION = "PostQuantum Commons"
AUDIT_SCHEMA_VERSION = "1.0.0"
DIFF_SCHEMA_VERSION = "1.0.0"
CBOM_SPEC_VERSION = "1.6"

from .agility import AgilityAssessment, AgilitySignal, compute_crypto_agility
from .archivescan import is_supported_archive_file, scan_archive_file
from .astscan import scan_python_ast
from .cbom import build_cbom, render_cbom
from .classify import Category, Exposure, Finding, classify, list_primitives
from .cloudscan import is_supported_cloud_file, scan_cloud_text
from .codescan import scan_source_text
from .config import AssetPolicy, PQAuditConfig, load_config, render_starter_config
from .diff import (
    DiffChange,
    DiffResult,
    diff_report_files,
    diff_reports,
    render_diff_json,
    render_diff_markdown,
    render_diff_text,
)
from .filescan import X509Info, parse_x509_der, parse_x509_metadata, scan_path
from .fleet import (
    ParsedTargets,
    discover_ct_hosts,
    extract_ct_hostnames,
    load_targets_file,
    parse_targets_text,
)
from .htmlreport import render_badge_svg, render_html
from .inventory import DiscoveryItem, SuppressedFinding, extract_ignore_reason, make_discovery
from .mcp import MCP_TOOLS, handle_mcp_request, serve_mcp_stdio
from .pcap import (
    PcapAnalysisResult,
    PcapSSHFlow,
    PcapTLSFlow,
    audit_pcap_file,
    is_supported_pcap_file,
    parse_pcap_bytes,
    scan_pcap_file,
)
from .policy import (
    COMPLIANCE_POLICIES,
    CustomPolicyRules,
    PolicyEvaluation,
    PolicyViolation,
    evaluate_policy,
    list_policies,
    resolve_policy_id,
)
from .report import (
    AuditReport,
    exceeds_fail_threshold,
    fails_pq_kex_policy,
    render_json,
    render_markdown,
    render_text,
)
from .risk import (
    Effort,
    Priority,
    RemediationItem,
    assess_item,
    build_remediation_plan,
    compute_readiness_score,
)
from .sarif import build_sarif, render_sarif
from .sbom import discover_from_sbom_dict, enrich_sbom_file
from .scan import (
    InstalledPackage,
    ScanResult,
    discover_environment,
    is_crypto_package,
    is_tls_package,
    scan_environment,
)
from .ssh import (
    SSHProbeResult,
    discover_ssh_endpoint,
    discoveries_from_ssh_probe,
    is_pq_ssh_kex,
    parse_ssh_kexinit_payload,
    parse_ssh_target,
    probe_ssh_endpoint,
)
from .standards import (
    AUTHORITATIVE_STANDARDS,
    STANDARDS_LAST_REVIEWED,
    StandardRecord,
    render_standards_json,
    render_standards_text,
)
from .tls import (
    TLS_NAMED_GROUPS,
    TLSProbeResult,
    build_tls13_client_hello,
    discover_tls_endpoint,
    discoveries_from_tls_probe,
    is_hybrid_pqc_group,
    parse_endpoint_target,
    parse_tls_server_hello,
    probe_tls13_hybrid_group,
    probe_tls_endpoint,
)

__all__ = [
    "__version__",
    "ORGANIZATION",
    "AUDIT_SCHEMA_VERSION",
    "DIFF_SCHEMA_VERSION",
    "CBOM_SPEC_VERSION",
    "Category",
    "Exposure",
    "Finding",
    "classify",
    "list_primitives",
    "DiscoveryItem",
    "SuppressedFinding",
    "extract_ignore_reason",
    "make_discovery",
    "InstalledPackage",
    "ScanResult",
    "is_tls_package",
    "is_crypto_package",
    "scan_environment",
    "discover_environment",
    "X509Info",
    "parse_x509_der",
    "parse_x509_metadata",
    "scan_path",
    "scan_source_text",
    "scan_python_ast",
    "is_supported_cloud_file",
    "scan_cloud_text",
    "is_supported_archive_file",
    "scan_archive_file",
    "AgilitySignal",
    "AgilityAssessment",
    "compute_crypto_agility",
    "discover_from_sbom_dict",
    "enrich_sbom_file",
    "ParsedTargets",
    "parse_targets_text",
    "load_targets_file",
    "extract_ct_hostnames",
    "discover_ct_hosts",
    "PcapTLSFlow",
    "PcapSSHFlow",
    "PcapAnalysisResult",
    "is_supported_pcap_file",
    "parse_pcap_bytes",
    "scan_pcap_file",
    "audit_pcap_file",
    "COMPLIANCE_POLICIES",
    "CustomPolicyRules",
    "PolicyViolation",
    "PolicyEvaluation",
    "resolve_policy_id",
    "list_policies",
    "evaluate_policy",
    "TLS_NAMED_GROUPS",
    "TLSProbeResult",
    "is_hybrid_pqc_group",
    "parse_endpoint_target",
    "build_tls13_client_hello",
    "parse_tls_server_hello",
    "probe_tls13_hybrid_group",
    "probe_tls_endpoint",
    "discoveries_from_tls_probe",
    "discover_tls_endpoint",
    "SSHProbeResult",
    "is_pq_ssh_kex",
    "parse_ssh_target",
    "parse_ssh_kexinit_payload",
    "probe_ssh_endpoint",
    "discoveries_from_ssh_probe",
    "discover_ssh_endpoint",
    "MCP_TOOLS",
    "handle_mcp_request",
    "serve_mcp_stdio",
    "Effort",
    "Priority",
    "RemediationItem",
    "assess_item",
    "build_remediation_plan",
    "compute_readiness_score",
    "AuditReport",
    "exceeds_fail_threshold",
    "fails_pq_kex_policy",
    "render_text",
    "render_markdown",
    "render_json",
    "render_html",
    "render_badge_svg",
    "build_cbom",
    "render_cbom",
    "build_sarif",
    "render_sarif",
    "AssetPolicy",
    "PQAuditConfig",
    "load_config",
    "render_starter_config",
    "DiffChange",
    "DiffResult",
    "diff_reports",
    "diff_report_files",
    "render_diff_text",
    "render_diff_markdown",
    "render_diff_json",
    "STANDARDS_LAST_REVIEWED",
    "StandardRecord",
    "AUTHORITATIVE_STANDARDS",
    "render_standards_text",
    "render_standards_json",
]
