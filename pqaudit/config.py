"""Configuration loader for pqaudit.toml per-asset confidentiality lifetimes."""

from __future__ import annotations

from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import Path
import re
from typing import Any

from .policy import CustomPolicyRules


@dataclass(frozen=True)
class AssetPolicy:
    pattern: str
    data_lifetime_years: float
    data_tier: str = "standard"
    usage_role: str | None = None
    migration_years: float | None = None


@dataclass(frozen=True)
class PQAuditConfig:
    data_lifetime_years: float = 5.0
    quantum_horizon_years: float | None = None
    paths: tuple[str, ...] = ()
    rules: tuple[str, ...] = ()
    hosts: tuple[str, ...] = ()
    ssh_hosts: tuple[str, ...] = ()
    targets_files: tuple[str, ...] = ()
    fail_on: str | None = None
    no_env: bool = False
    org_profile: str = "smb"
    target_type: str = "app"
    assets: tuple[AssetPolicy, ...] = field(default_factory=tuple)
    policy: CustomPolicyRules = field(default_factory=CustomPolicyRules)

    def resolve_asset_policy(self, location: str) -> AssetPolicy | None:
        """Return the most specific matching AssetPolicy for `location`, or None."""
        best: AssetPolicy | None = None
        for policy in self.assets:
            if fnmatch(location, policy.pattern) or location == policy.pattern:
                if best is None or len(policy.pattern) > len(best.pattern):
                    best = policy
        return best

    def resolve_data_lifetime(self, location: str, default_override: float | None = None) -> float:
        """Return per-asset data lifetime matching location, or default."""
        base = self.data_lifetime_years if default_override is None else default_override
        best = self.resolve_asset_policy(location)
        return best.data_lifetime_years if best is not None else base


def _strip_toml_comment(line: str) -> str:
    in_double = False
    in_single = False
    cleaned: list[str] = []
    for ch in line:
        if ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "'" and not in_double:
            in_single = not in_single
        elif ch == "#" and not in_double and not in_single:
            break
        cleaned.append(ch)
    return "".join(cleaned).strip()


def _parse_toml_fallback(text: str) -> dict[str, Any]:
    """Minimal TOML subset parser for Python 3.10 compatibility (tables, scalars, multi-line arrays)."""
    root: dict[str, Any] = {}
    current: dict[str, Any] = root
    pending_key: str | None = None
    pending_buf: list[str] = []

    for raw_line in text.splitlines():
        line = _strip_toml_comment(raw_line)
        if not line:
            continue

        if pending_key is not None:
            pending_buf.append(line)
            joined = " ".join(pending_buf)
            if "]" in line:
                current[pending_key] = _parse_toml_value(joined)
                pending_key = None
                pending_buf = []
            continue

        if line.startswith("[") and line.endswith("]"):
            header = line[1:-1].strip()
            parts = [
                m.group(1) if m.group(1) is not None else m.group(2)
                for m in re.finditer(r'"([^"]+)"|([^.\s]+)', header)
            ]
            target = root
            for part in parts:
                target = target.setdefault(part, {})
            current = target
            continue

        if "=" in line:
            key_raw, val_raw = line.split("=", 1)
            key = key_raw.strip().strip('"')
            val = val_raw.strip()
            if val.startswith("[") and not val.endswith("]"):
                pending_key = key
                pending_buf = [val]
            else:
                current[key] = _parse_toml_value(val)

    return root


def _parse_toml_value(val: str) -> Any:
    if val.startswith('"') and val.endswith('"'):
        return val[1:-1]
    if val.startswith("'") and val.endswith("'"):
        return val[1:-1]
    if val == "true":
        return True
    if val == "false":
        return False
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [
            item.strip().strip('"').strip("'")
            for item in inner.split(",")
            if item.strip()
        ]
    try:
        return float(val) if "." in val else int(val)
    except ValueError:
        return val


def _loads_toml(text: str) -> dict[str, Any]:
    try:
        import tomllib  # Python 3.11+

        return tomllib.loads(text)
    except ImportError:
        return _parse_toml_fallback(text)


def load_config(path: str | Path) -> PQAuditConfig:
    """Load a pqaudit.toml configuration file into a PQAuditConfig."""
    cfg_path = Path(path)
    if not cfg_path.exists():
        raise FileNotFoundError(f"Config file not found: {path}")
    data = _loads_toml(cfg_path.read_text(encoding="utf-8"))

    audit = data.get("audit", {}) if isinstance(data.get("audit"), dict) else {}
    scoring = data.get("scoring", {}) if isinstance(data.get("scoring"), dict) else {}
    assets_raw = data.get("assets", {}) if isinstance(data.get("assets"), dict) else {}
    policy_raw = data.get("policy", {}) if isinstance(data.get("policy"), dict) else {}

    asset_policies: list[AssetPolicy] = []
    for pattern, settings in assets_raw.items():
        if isinstance(settings, dict):
            lifetime = float(settings.get("data_lifetime_years", audit.get("data_lifetime_years", 5.0)))
            dtier = str(settings.get("data_tier", "standard")).strip().lower()
            urole_raw = settings.get("usage_role")
            urole = str(urole_raw).strip().lower() if urole_raw else None
            myears_raw = settings.get("migration_years")
            myears = float(myears_raw) if myears_raw is not None else None
            asset_policies.append(
                AssetPolicy(
                    pattern=str(pattern),
                    data_lifetime_years=lifetime,
                    data_tier=dtier,
                    usage_role=urole,
                    migration_years=myears,
                )
            )
        elif isinstance(settings, (int, float)):
            asset_policies.append(
                AssetPolicy(pattern=str(pattern), data_lifetime_years=float(settings))
            )

    fail_on_raw = audit.get("fail_on")
    fail_on = str(fail_on_raw).lower() if fail_on_raw else None

    pack_raw = policy_raw.get("pack") or audit.get("policy") or scoring.get("compliance")
    custom_policy = CustomPolicyRules(
        pack=str(pack_raw).strip() if pack_raw else None,
        allow=tuple(str(x) for x in (policy_raw.get("allow") or ())),
        warn=tuple(str(x) for x in (policy_raw.get("warn") or ())),
        deny=tuple(str(x) for x in (policy_raw.get("deny") or ())),
    )

    org_profile = str(scoring.get("org_profile") or audit.get("org_profile") or "smb").strip().lower()
    target_type = str(scoring.get("target_type") or audit.get("target_type") or "app").strip().lower()

    return PQAuditConfig(
        data_lifetime_years=float(audit.get("data_lifetime_years", 5.0)),
        quantum_horizon_years=float(horizon) if (horizon := audit.get("quantum_horizon_years")) is not None else None,
        paths=tuple(str(p) for p in (audit.get("paths") or ())),
        rules=tuple(str(r) for r in (audit.get("rules") or ())),
        hosts=tuple(str(h) for h in (audit.get("hosts") or ())),
        ssh_hosts=tuple(str(h) for h in (audit.get("ssh_hosts") or ())),
        targets_files=tuple(str(f) for f in (audit.get("targets_files") or ())),
        fail_on=fail_on,
        no_env=bool(audit.get("no_env", False)),
        org_profile=org_profile,
        target_type=target_type,
        assets=tuple(asset_policies),
        policy=custom_policy,
    )


STARTER_PROFILES: dict[str, str] = {
    "default": """# pqaudit configuration
[audit]
data_lifetime_years = 5
# quantum_horizon_years = 10  # default: the years left until 2035 (NIST IR 8547)
paths = ["."]
hosts = []
# fail_on = "p0"

[assets."*.pub"]
data_lifetime_years = 5
""",
    "clinic": """# pqaudit: Healthcare / Clinic Profile
# Patient records often require 15-25+ years of confidentiality (high HNDL priority).
[audit]
data_lifetime_years = 10
# quantum_horizon_years = 10  # default: the years left until 2035 (NIST IR 8547)
paths = ["."]
hosts = []
fail_on = "p0"

[assets."*patient*"]
data_lifetime_years = 25

[assets."*ehr*"]
data_lifetime_years = 25

[assets."*backup*"]
data_lifetime_years = 20

[assets."*marketing*"]
data_lifetime_years = 1
""",
    "ngo": """# pqaudit: NGO / Nonprofit Profile
# Protects donor, legal, and beneficiary records with long confidentiality needs.
[audit]
data_lifetime_years = 7
# quantum_horizon_years = 10  # default: the years left until 2035 (NIST IR 8547)
paths = ["."]
hosts = []
fail_on = "p0"

[assets."*donor*"]
data_lifetime_years = 15

[assets."*beneficiary*"]
data_lifetime_years = 20

[assets."*public*"]
data_lifetime_years = 1
""",
    "local-gov": """# pqaudit: Local Government / Municipal Profile
# Protects citizen tax, permit, and legal records over multi-decade retention windows.
[audit]
data_lifetime_years = 10
# quantum_horizon_years = 10  # default: the years left until 2035 (NIST IR 8547)
paths = ["."]
hosts = []
fail_on = "p0"

[assets."*citizen*"]
data_lifetime_years = 25

[assets."*tax*"]
data_lifetime_years = 25

[assets."*public*"]
data_lifetime_years = 1
""",
    "startup": """# pqaudit: Small Firm / Startup Profile
[audit]
data_lifetime_years = 5
# quantum_horizon_years = 10  # default: the years left until 2035 (NIST IR 8547)
paths = ["."]
hosts = []
fail_on = "p0"

[assets."*auth*"]
data_lifetime_years = 10

[assets."*api*"]
data_lifetime_years = 7

[assets."*marketing*"]
data_lifetime_years = 1
""",
}


def render_starter_config(profile: str = "default") -> str:
    """Return a ready-to-use pqaudit.toml starter configuration for a small-organisation profile."""
    key = profile.strip().lower()
    if key not in STARTER_PROFILES:
        valid = ", ".join(sorted(STARTER_PROFILES))
        raise ValueError(f"Unknown profile '{profile}'. Choose from: {valid}")
    return STARTER_PROFILES[key]
