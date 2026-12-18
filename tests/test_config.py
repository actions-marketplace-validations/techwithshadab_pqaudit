import contextlib
import io
import json
from pathlib import Path
import tempfile

from pqaudit.cli import main
from pqaudit.config import _parse_toml_fallback, load_config
from pqaudit.inventory import make_discovery
from pqaudit.risk import Priority, build_remediation_plan


def test_load_config_and_per_asset_lifetimes():
    toml_text = """
# Clinic policy
[audit]
data_lifetime_years = 3
quantum_horizon_years = 10
paths = ["."]
no_env = true
fail_on = "p0"

[assets."patient-portal.clinic.org:*"]
data_lifetime_years = 25

[assets."marketing.clinic.org:*"]
data_lifetime_years = 1
"""
    # Test Python 3.10 fallback parser directly
    parsed_fallback = _parse_toml_fallback(toml_text)
    assert parsed_fallback["audit"]["data_lifetime_years"] == 3
    assert parsed_fallback["audit"]["no_env"] is True
    assert parsed_fallback["assets"]["patient-portal.clinic.org:*"]["data_lifetime_years"] == 25

    with tempfile.TemporaryDirectory() as tmp:
        cfg_path = Path(tmp) / "pqaudit.toml"
        cfg_path.write_text(toml_text, encoding="utf-8")
        cfg = load_config(cfg_path)

    assert cfg.data_lifetime_years == 3.0
    assert cfg.quantum_horizon_years == 10.0
    assert cfg.no_env is True
    assert cfg.fail_on == "p0"
    assert cfg.resolve_data_lifetime("patient-portal.clinic.org:443") == 25.0
    assert cfg.resolve_data_lifetime("marketing.clinic.org:443") == 1.0
    assert cfg.resolve_data_lifetime("other.clinic.org:443") == 3.0

    # Verify per-asset HNDL differentiation in remediation plan
    items = [
        make_discovery(
            source="tls_endpoint",
            location="patient-portal.clinic.org:443",
            primitive="ecdh",
            detail="Patient portal TLS",
            internet_facing=True,
        ),
        make_discovery(
            source="tls_endpoint",
            location="marketing.clinic.org:443",
            primitive="ecdh",
            detail="Marketing site TLS",
            internet_facing=True,
        ),
    ]
    plan = build_remediation_plan(
        items,
        data_lifetime_years=cfg.data_lifetime_years,
        quantum_horizon_years=cfg.quantum_horizon_years,
        lifetime_resolver=cfg.resolve_data_lifetime,
    )
    by_loc = {entry.item.location: entry for entry in plan}
    assert by_loc["patient-portal.clinic.org:443"].priority is Priority.P0
    assert by_loc["patient-portal.clinic.org:443"].hndl_at_risk is True
    assert by_loc["marketing.clinic.org:443"].priority is Priority.P1
    assert by_loc["marketing.clinic.org:443"].hndl_at_risk is False


def test_cli_audit_with_config_file():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "nginx.conf").write_text("ssl_ecdh_curve X25519;\n", encoding="utf-8")
        cfg_path = root / "pqaudit.toml"
        cfg_path.write_text(
            '[audit]\nno_env = true\ndata_lifetime_years = 1\n\n[assets."nginx.conf"]\ndata_lifetime_years = 20\n',
            encoding="utf-8",
        )
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = main(["audit", "--config", str(cfg_path), "--path", str(root), "--format", "json"])
        assert code == 0
        payload = json.loads(buf.getvalue())
        assert payload["summary"]["P0"] == 1
        assert payload["remediation_plan"][0]["hndl_at_risk"] is True
