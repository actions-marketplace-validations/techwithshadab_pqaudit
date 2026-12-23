"""Deep Cloud KMS, CloudFormation, and Kubernetes cert-manager PKI scanner (pure stdlib).

Inspects Terraform (.tf), AWS CloudFormation (.json/.yaml/.yml), and Kubernetes
cert-manager manifests for quantum-vulnerable KMS keys, TLS policies, certificate
key specs, and long certificate lifetimes.
"""

from __future__ import annotations

import json
from pathlib import Path
import re

from .inventory import DiscoveryItem, make_discovery


_TF_RESOURCE_RE = re.compile(
    r'resource\s+"(aws_kms_key|aws_acm_certificate|aws_lb_listener|aws_cloudfront_distribution|'
    r'google_kms_crypto_key|azurerm_key_vault_key)"\s+"([^"]+)"\s*\{',
    re.IGNORECASE,
)

_CFN_MARKERS = (
    "AWSTemplateFormatVersion",
    "AWS::KMS::Key",
    "AWS::CertificateManager::Certificate",
    "AWS::ElasticLoadBalancingV2::Listener",
    "AWS::CloudFront::Distribution",
)

_K8S_CERT_MANAGER_RE = re.compile(
    r"(?m)^[^\S\n]*apiVersion:\s*cert-manager\.io/",
    re.IGNORECASE,
)

_KEYSPEC_MAP: dict[str, tuple[str, str]] = {
    "RSA_2048": ("rsa", "Cloud KMS RSA-2048 asymmetric key (broken by Shor)"),
    "RSA_3072": ("rsa", "Cloud KMS RSA-3072 asymmetric key (broken by Shor)"),
    "RSA_4096": ("rsa", "Cloud KMS RSA-4096 asymmetric key (broken by Shor)"),
    "ECC_NIST_P256": ("ecdsa", "Cloud KMS ECC NIST P-256 key (broken by Shor)"),
    "ECC_NIST_P384": ("ecdsa", "Cloud KMS ECC NIST P-384 key (broken by Shor)"),
    "ECC_NIST_P521": ("ecdsa", "Cloud KMS ECC NIST P-521 key (broken by Shor)"),
    "ECC_SECG_P256K1": ("secp256k1", "Cloud KMS secp256k1 key (broken by Shor)"),
    "EC_PRIME256V1": ("ecdsa", "Cloud ACM ECDSA P-256 certificate key (broken by Shor)"),
    "EC_SECP384R1": ("ecdsa", "Cloud ACM ECDSA P-384 certificate key (broken by Shor)"),
    "EC_SECP521R1": ("ecdsa", "Cloud ACM ECDSA P-521 certificate key (broken by Shor)"),
    "SYMMETRIC_DEFAULT": ("aes-256", "Cloud KMS AES-256-GCM symmetric key"),
    "GOOGLE_SYMMETRIC_ENCRYPTION": ("aes-256", "GCP Cloud KMS AES-256 symmetric key"),
}


def _brace_pairs(text: str) -> dict[int, int]:
    """Map every `{` that is closed to the position of its `}`, in one pass."""
    pairs: dict[int, int] = {}
    stack: list[int] = []
    for match in re.finditer(r"[{}]", text):
        if match.group() == "{":
            stack.append(match.start())
        elif stack:
            pairs[stack.pop()] = match.start()
    return pairs


def _scan_terraform_cloud(text: str, location: str) -> list[DiscoveryItem]:
    items: list[DiscoveryItem] = []
    resources = list(_TF_RESOURCE_RE.finditer(text))
    pairs = _brace_pairs(text) if resources else {}
    line_no, counted = 1, 0

    for index, match in enumerate(resources):
        res_type = match.group(1).lower()
        res_name = match.group(2)
        # Resources do not nest, so a block ends at its own brace or, in a broken file,
        # where the next resource starts. Each character is then read only once.
        following = resources[index + 1].start() if index + 1 < len(resources) else len(text)
        block = text[match.end() : min(pairs.get(match.end() - 1, following), following)]
        line_no += text.count("\n", counted, match.start())
        counted = match.start()
        loc = f"{location}:{line_no} ({res_type}.{res_name})"

        if res_type == "aws_kms_key":
            spec_m = re.search(r'customer_master_key_spec\s*=\s*"([^"]+)"', block)
            usage_m = re.search(r'key_usage\s*=\s*"([^"]+)"', block)
            spec = (spec_m.group(1) if spec_m else "SYMMETRIC_DEFAULT").upper()
            usage = (usage_m.group(1) if usage_m else "ENCRYPT_DECRYPT").upper()
            if spec in _KEYSPEC_MAP:
                prim, desc = _KEYSPEC_MAP[spec]
                items.append(
                    make_discovery(
                        source="cloud_iac",
                        location=loc,
                        primitive=prim,
                        detail=f"Terraform AWS KMS key `{spec}` (usage: {usage}): {desc}",
                        internet_facing=False,
                        confidence="high",
                    )
                )

        elif res_type == "aws_acm_certificate":
            alg_m = re.search(r'key_algorithm\s*=\s*"([^"]+)"', block)
            alg = (alg_m.group(1) if alg_m else "RSA_2048").upper()
            prim, desc = _KEYSPEC_MAP.get(alg, ("rsa", f"Terraform AWS ACM certificate `{alg}`"))
            items.append(
                make_discovery(
                    source="cloud_iac",
                    location=loc,
                    primitive=prim,
                    detail=f"Terraform AWS ACM certificate `{alg}`: {desc}",
                    internet_facing=True,
                    confidence="high",
                )
            )

        elif res_type in ("aws_lb_listener", "aws_cloudfront_distribution"):
            pol_m = re.search(r'(?:ssl_policy|minimum_protocol_version)\s*=\s*"([^"]+)"', block)
            if pol_m:
                pol = pol_m.group(1)
                low = pol.lower()
                if any(tok in low for tok in ("tlsv1_", "tlsv1.0", "tlsv1.1", "tls-1-0", "tls-1-1", "2016-08", "sslv3")):
                    items.append(
                        make_discovery(
                            source="cloud_iac",
                            location=loc,
                            primitive="sha-1",
                            detail=f"Terraform `{res_type}` uses legacy TLS policy `{pol}`",
                            internet_facing=True,
                            confidence="high",
                        )
                    )
                elif "tls13" in low or "tlsv1.3" in low or "tls-1-3" in low:
                    items.append(
                        make_discovery(
                            source="cloud_iac",
                            location=loc,
                            primitive="ecdh",
                            detail=f"Terraform `{res_type}` TLS 1.3 policy `{pol}` (verify hybrid ML-KEM support)",
                            internet_facing=True,
                            confidence="high",
                        )
                    )
                else:
                    items.append(
                        make_discovery(
                            source="cloud_iac",
                            location=loc,
                            primitive="ecdh",
                            detail=f"Terraform `{res_type}` TLS policy `{pol}` lacks TLS 1.3 / hybrid PQC",
                            internet_facing=True,
                            confidence="high",
                        )
                    )

        elif res_type == "google_kms_crypto_key":
            alg_m = re.search(r'algorithm\s*=\s*"([^"]+)"', block)
            alg = (alg_m.group(1) if alg_m else "GOOGLE_SYMMETRIC_ENCRYPTION").upper()
            if "PQ_SIGN_ML_DSA" in alg or "ML_DSA" in alg:
                prim = "ml-dsa-65" if "65" in alg else ("ml-dsa-87" if "87" in alg else "ml-dsa")
                items.append(
                    make_discovery(
                        source="cloud_iac",
                        location=loc,
                        primitive=prim,
                        detail=f"Terraform GCP Cloud KMS PQC key `{alg}`",
                        confidence="high",
                    )
                )
            elif "PQ_SIGN_SLH_DSA" in alg or "SLH_DSA" in alg:
                items.append(
                    make_discovery(
                        source="cloud_iac",
                        location=loc,
                        primitive="slh-dsa",
                        detail=f"Terraform GCP Cloud KMS PQC key `{alg}`",
                        confidence="high",
                    )
                )
            elif "SECP256K1" in alg:
                items.append(
                    make_discovery(
                        source="cloud_iac",
                        location=loc,
                        primitive="secp256k1",
                        detail=f"Terraform GCP Cloud KMS secp256k1 key `{alg}`",
                        confidence="high",
                    )
                )
            elif alg.startswith("RSA_"):
                items.append(
                    make_discovery(
                        source="cloud_iac",
                        location=loc,
                        primitive="rsa",
                        detail=f"Terraform GCP Cloud KMS RSA key `{alg}`",
                        confidence="high",
                    )
                )
            elif alg.startswith("EC_"):
                items.append(
                    make_discovery(
                        source="cloud_iac",
                        location=loc,
                        primitive="ecdsa",
                        detail=f"Terraform GCP Cloud KMS ECDSA key `{alg}`",
                        confidence="high",
                    )
                )
            elif alg in _KEYSPEC_MAP:
                prim, desc = _KEYSPEC_MAP[alg]
                items.append(
                    make_discovery(
                        source="cloud_iac",
                        location=loc,
                        primitive=prim,
                        detail=f"Terraform GCP Cloud KMS key `{alg}`: {desc}",
                        confidence="high",
                    )
                )

        elif res_type == "azurerm_key_vault_key":
            kt_m = re.search(r'key_type\s*=\s*"([^"]+)"', block)
            ks_m = re.search(r'key_size\s*=\s*(\d+)', block)
            curve_m = re.search(r'curve\s*=\s*"([^"]+)"', block)
            ktype = (kt_m.group(1) if kt_m else "RSA").upper()
            ksize = int(ks_m.group(1)) if ks_m else None
            curve = (curve_m.group(1) if curve_m else "").upper()
            if ktype.startswith("RSA"):
                weak_note = "; classically weak < 2048 bits" if (ksize is not None and ksize < 2048) else ""
                size_note = f"-{ksize}" if ksize else ""
                items.append(
                    make_discovery(
                        source="cloud_iac",
                        location=loc,
                        primitive="rsa",
                        detail=f"Terraform Azure Key Vault key `{ktype}{size_note}`{weak_note}",
                        confidence="high",
                    )
                )
            elif ktype.startswith("EC"):
                prim = "secp256k1" if curve == "P-256K" else "ecdsa"
                items.append(
                    make_discovery(
                        source="cloud_iac",
                        location=loc,
                        primitive=prim,
                        detail=f"Terraform Azure Key Vault key `{ktype}` (curve: {curve or 'default'})",
                        confidence="high",
                    )
                )

    return items


def _scan_cloudformation(text: str, location: str, suffix: str) -> list[DiscoveryItem]:
    if not any(marker in text for marker in _CFN_MARKERS):
        return []

    items: list[DiscoveryItem] = []

    if suffix == ".json":
        try:
            data = json.loads(text)
        except (json.JSONDecodeError, RecursionError):
            return []
        resources = data.get("Resources") if isinstance(data, dict) else None
        if not isinstance(resources, dict):
            return []
        for logical_id, res in resources.items():
            if not isinstance(res, dict):
                continue
            rtype = str(res.get("Type") or "")
            props = res.get("Properties") if isinstance(res.get("Properties"), dict) else {}
            loc = f"{location} ({logical_id})"
            if rtype == "AWS::KMS::Key":
                spec = str(props.get("KeySpec") or "SYMMETRIC_DEFAULT").upper()
                if spec in _KEYSPEC_MAP:
                    prim, desc = _KEYSPEC_MAP[spec]
                    items.append(
                        make_discovery(
                            source="cloud_iac",
                            location=loc,
                            primitive=prim,
                            detail=f"CloudFormation AWS::KMS::Key `{spec}`: {desc}",
                            confidence="high",
                        )
                    )
            elif rtype == "AWS::CertificateManager::Certificate":
                alg = str(props.get("KeyAlgorithm") or "RSA_2048").upper()
                prim, desc = _KEYSPEC_MAP.get(alg, ("rsa", f"CloudFormation ACM certificate `{alg}`"))
                items.append(
                    make_discovery(
                        source="cloud_iac",
                        location=loc,
                        primitive=prim,
                        detail=f"CloudFormation ACM certificate `{alg}`: {desc}",
                        internet_facing=True,
                        confidence="high",
                    )
                )
            elif rtype == "AWS::ElasticLoadBalancingV2::Listener":
                pol = str(props.get("SslPolicy") or "")
                if pol:
                    low = pol.lower()
                    prim = "sha-1" if any(t in low for t in ("2016-08", "tls-1-0", "tls-1-1")) else "ecdh"
                    items.append(
                        make_discovery(
                            source="cloud_iac",
                            location=loc,
                            primitive=prim,
                            detail=f"CloudFormation ALB listener SslPolicy `{pol}`",
                            internet_facing=True,
                            confidence="high",
                        )
                    )
        return items

    # YAML CloudFormation template (pure stdlib line-based extraction)
    for line_no, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m_ks = re.match(r"^(?:KeySpec|KeyAlgorithm):\s*['\"]?([A-Za-z0-9_-]+)['\"]?", stripped)
        if m_ks:
            spec = m_ks.group(1).upper()
            if spec in _KEYSPEC_MAP:
                prim, desc = _KEYSPEC_MAP[spec]
                items.append(
                    make_discovery(
                        source="cloud_iac",
                        location=f"{location}:{line_no}",
                        primitive=prim,
                        detail=f"CloudFormation `{spec}`: {desc}",
                        internet_facing=stripped.startswith("KeyAlgorithm"),
                        confidence="high",
                    )
                )
        m_pol = re.match(r"^(?:SslPolicy|MinimumProtocolVersion):\s*['\"]?([^'\"\s#]+)['\"]?", stripped)
        if m_pol:
            pol = m_pol.group(1)
            low = pol.lower()
            prim = "sha-1" if any(t in low for t in ("2016-08", "tlsv1_", "tlsv1.0", "tlsv1.1", "tls-1-0", "tls-1-1")) else "ecdh"
            items.append(
                make_discovery(
                    source="cloud_iac",
                    location=f"{location}:{line_no}",
                    primitive=prim,
                    detail=f"CloudFormation TLS policy `{pol}`",
                    internet_facing=True,
                    confidence="high",
                )
            )
    return items


def _scan_k8s_cert_manager(text: str, location: str) -> list[DiscoveryItem]:
    if not _K8S_CERT_MANAGER_RE.search(text):
        return []

    items: list[DiscoveryItem] = []
    docs = re.split(r"(?m)^---[^\S\n]*$", text)
    line_offset = 0
    for doc in docs:
        kind_m = re.search(r"(?m)^[^\S\n]*kind:\s*(\S+)", doc)
        name_m = re.search(r"(?m)^[^\S\n]*name:\s*['\"]?([^'\"\s#]+)['\"]?", doc)
        kind = kind_m.group(1) if kind_m else ""
        res_name = name_m.group(1) if name_m else "unnamed"
        if kind == "Certificate":
            alg_m = re.search(r"(?m)^[^\S\n]*algorithm:\s*['\"]?([A-Za-z0-9_-]+)['\"]?", doc)
            size_m = re.search(r"(?m)^[^\S\n]*size:\s*(\d+)", doc)
            dur_m = re.search(r"(?m)^[^\S\n]*duration:\s*['\"]?(\d+)h['\"]?", doc)
            alg = (alg_m.group(1) if alg_m else "RSA").upper()
            size = int(size_m.group(1)) if size_m else None
            dur_hours = int(dur_m.group(1)) if dur_m else None

            prim = {"RSA": "rsa", "ECDSA": "ecdsa", "ED25519": "ed25519"}.get(alg, alg.lower())
            notes: list[str] = []
            if size is not None:
                notes.append(f"{size}-bit")
                if prim == "rsa" and size < 2048:
                    notes.append("classically weak < 2048 bits")
            if dur_hours is not None and dur_hours > 8760:
                notes.append(f"long-lived duration {dur_hours}h (>365d; reduces crypto-agility)")
            note_str = f" ({'; '.join(notes)})" if notes else ""
            anchor = alg_m or kind_m
            loc_line = line_offset + 1 + (doc.count("\n", 0, anchor.start()) if anchor else 0)
            items.append(
                make_discovery(
                    source="k8s_pki",
                    location=f"{location}:{loc_line} (Certificate/{res_name})",
                    primitive=prim,
                    detail=f"Kubernetes cert-manager Certificate `{res_name}` privateKey `{alg}`{note_str}",
                    internet_facing=True,
                    confidence="high",
                )
            )
        # The newline that ends the `---` line is still there, at the start of the next document.
        line_offset += doc.count("\n")

    return items


def is_supported_cloud_file(path: Path) -> bool:
    return path.suffix.lower() in {".tf", ".yaml", ".yml", ".json"}


def scan_cloud_text(path: Path, text: str, location: str) -> list[DiscoveryItem]:
    """Scan Terraform, CloudFormation, and Kubernetes cert-manager manifests."""
    suffix = path.suffix.lower()
    if suffix == ".tf":
        return _scan_terraform_cloud(text, location)
    if suffix == ".json":
        return _scan_cloudformation(text, location, suffix)
    if suffix in (".yaml", ".yml"):
        items = _scan_cloudformation(text, location, suffix)
        items.extend(_scan_k8s_cert_manager(text, location))
        return items
    return []
