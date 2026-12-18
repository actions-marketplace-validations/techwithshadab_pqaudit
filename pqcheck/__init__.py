"""pqcheck — Post-quantum readiness auditing for small organisations, by PostQuantum Commons."""

__version__ = "1.4.0"
ORGANIZATION = "PostQuantum Commons"
AUDIT_SCHEMA_VERSION = "1.0.0"
DIFF_SCHEMA_VERSION = "1.0.0"
CBOM_SPEC_VERSION = "1.6"

from .cbom import build_cbom, render_cbom
from .classify import Category, Exposure, Finding, classify, list_primitives
from .codescan import scan_source_text
from .config import AssetPolicy, PQCheckConfig, QrcConfig, load_config, render_starter_config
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
from .htmlreport import render_badge_svg, render_html
from .inventory import DiscoveryItem, make_discovery
from .report import (
    AuditReport,
    exceeds_fail_threshold,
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
from .scan import (
    InstalledPackage,
    ScanResult,
    discover_environment,
    is_crypto_package,
    is_tls_package,
    scan_environment,
)
from .standards import (
    AUTHORITATIVE_STANDARDS,
    STANDARDS_LAST_REVIEWED,
    StandardRecord,
    render_standards_json,
    render_standards_text,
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
    "compute_readiness_score",
    "AuditReport",
    "exceeds_fail_threshold",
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
    "PQCheckConfig",
    "QrcConfig",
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
