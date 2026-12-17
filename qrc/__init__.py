"""Quantum Ready Commons: post-quantum readiness auditing for small organisations."""

__version__ = "1.0.0"
AUDIT_SCHEMA_VERSION = "1.0.0"
DIFF_SCHEMA_VERSION = "1.0.0"
CBOM_SPEC_VERSION = "1.6"

from .cbom import build_cbom, render_cbom
from .classify import Category, Exposure, Finding, classify, list_primitives
from .config import AssetPolicy, QrcConfig, load_config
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
from .inventory import DiscoveryItem, make_discovery
from .report import (
    AuditReport,
    exceeds_fail_threshold,
    render_json,
    render_markdown,
    render_text,
)
from .risk import Effort, Priority, RemediationItem, assess_item, build_remediation_plan
from .scan import (
    InstalledPackage,
    ScanResult,
    discover_environment,
    is_crypto_package,
    is_tls_package,
    scan_environment,
)
from .tls import (
    TLSProbeResult,
    discover_tls_endpoint,
    discoveries_from_tls_probe,
    is_hybrid_pqc_group,
    probe_tls_endpoint,
)

__all__ = [
    "__version__",
    "AUDIT_SCHEMA_VERSION",
    "DIFF_SCHEMA_VERSION",
    "CBOM_SPEC_VERSION",
    "Category",
    "Exposure",
    "Finding",
    "classify",
    "list_primitives",
    "DiscoveryItem",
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
    "TLSProbeResult",
    "is_hybrid_pqc_group",
    "probe_tls_endpoint",
    "discoveries_from_tls_probe",
    "discover_tls_endpoint",
    "Effort",
    "Priority",
    "RemediationItem",
    "assess_item",
    "build_remediation_plan",
    "AuditReport",
    "exceeds_fail_threshold",
    "render_text",
    "render_markdown",
    "render_json",
    "build_cbom",
    "render_cbom",
    "AssetPolicy",
    "QrcConfig",
    "load_config",
    "DiffChange",
    "DiffResult",
    "diff_reports",
    "diff_report_files",
    "render_diff_text",
    "render_diff_markdown",
    "render_diff_json",
]
