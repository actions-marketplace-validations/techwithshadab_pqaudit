import json
from pathlib import Path

from pqcheck import AuditReport, ScanResult, build_remediation_plan, scan_path


GOLDEN_DIR = Path(__file__).resolve().parent / "fixtures" / "golden_corpus"


def test_golden_corpus_analyzer_regression():
    expected = json.loads((GOLDEN_DIR / "expected_golden.json").read_text(encoding="utf-8"))
    items = scan_path(GOLDEN_DIR, include_tests=True)
    plan = build_remediation_plan(
        items,
        data_lifetime_years=expected["data_lifetime_years"],
        quantum_horizon_years=expected["quantum_horizon_years"],
    )
    report = AuditReport(
        environment=ScanResult("3.12.8", "OpenSSL 3.0.15", ()),
        data_lifetime_years=expected["data_lifetime_years"],
        quantum_horizon_years=expected["quantum_horizon_years"],
        plan=plan,
        scanned_paths=(str(GOLDEN_DIR),),
    )

    assert report.summary_counts() == expected["expected_summary"]

    actual_pairs = {
        (entry.item.location, entry.item.finding.primitive, entry.priority.value)
        for entry in plan
    }
    for exp in expected["expected_findings"]:
        key = (exp["location"], exp["primitive"], exp["priority"])
        assert key in actual_pairs, f"Missing expected golden finding: {key}"

    actual_locations = {entry.item.location for entry in plan}
    for forbidden in expected["must_not_flag"]:
        assert forbidden not in actual_locations, f"Suppressed line was flagged: {forbidden}"
