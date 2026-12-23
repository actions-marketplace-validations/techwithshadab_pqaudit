"""Deep Cloud KMS, CloudFormation, Envoy, and Kubernetes cert-manager PKI scanner (pure stdlib).

Inspects Terraform (.tf), AWS CloudFormation (.json/.yaml/.yml), and Kubernetes
cert-manager manifests for quantum-vulnerable KMS keys, TLS policies, certificate
key specs, and long certificate lifetimes.
"""

from __future__ import annotations

import json
from pathlib import Path
import re

from .algnames import parse_cipher_list
from .configs import note_fallbacks, read_groups
from .envoytls import is_envoy, read_contexts
from .iacfix import OLD_CLOUDFRONT, read_elb_policy
from .inventory import DiscoveryItem, make_discovery


_TF_RESOURCE_RE = re.compile(
    r'resource\s+"(aws_kms_key|aws_acm_certificate|aws_lb_listener|aws_alb_listener|aws_cloudfront_distribution|'
    r'google_kms_crypto_key|google_compute_ssl_policy|azurerm_key_vault_key)"\s+"([^"]+)"\s*\{',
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
    "ECC_NIST_EDWARDS25519": ("ed25519", "Cloud KMS Ed25519 key (broken by Shor)"),
    "ML_DSA_44": ("ml-dsa-44", "Cloud KMS ML-DSA-44 signing key (FIPS 204)"),
    "ML_DSA_65": ("ml-dsa-65", "Cloud KMS ML-DSA-65 signing key (FIPS 204)"),
    "ML_DSA_87": ("ml-dsa-87", "Cloud KMS ML-DSA-87 signing key (FIPS 204)"),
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


def _elb_item(name: str | None, where: str, location: str) -> DiscoveryItem:
    """Judge the TLS policy of an AWS load balancer by what its name says."""
    policy = read_elb_policy(name or "ELBSecurityPolicy-2016-08")
    if policy is None:
        primitive, says = "ecdh", f"has TLS policy `{name}`, which pqaudit does not know (verify hybrid ML-KEM support)"
    else:
        shown = f"TLS policy `{policy.name}`" if name else f"no TLS policy, so AWS uses `{policy.name}`"
        if policy.oldest < "1.2":
            primitive, says = "sha-1", f"has {shown}, which allows TLS {policy.oldest}"
        elif policy.hybrid:
            primitive, says = "x25519mlkem768", f"has {shown}, which offers hybrid ML-KEM"
        else:
            primitive, says = "ecdh", f"has {shown}, which has no hybrid ML-KEM"
        if policy.better:
            says += f"; use `{policy.better}`"
    return make_discovery(
        source="cloud_iac", location=location, primitive=primitive, detail=f"{where} {says}", internet_facing=True
    )


def _cloudfront_item(version: str, where: str, location: str) -> DiscoveryItem:
    """Judge a CloudFront minimum. Every CloudFront policy offers hybrid to viewers that use TLS 1.3."""
    if version in OLD_CLOUDFRONT:
        primitive, says = "sha-1", f"allows deprecated TLS (`{version}`); use `TLSv1.2_2021`"
    else:
        primitive, says = "x25519mlkem768", f"has `{version}`, and CloudFront offers hybrid ML-KEM on every policy"
    return make_discovery(
        source="cloud_iac", location=location, primitive=primitive, detail=f"{where} {says}", internet_facing=True
    )


def _scan_envoy(text: str, location: str) -> list[DiscoveryItem]:
    """Read the TLS settings of an Envoy config: groups, versions, cipher suites and policies."""
    if not is_envoy(text):
        return []
    items: list[DiscoveryItem] = []

    def add(line: int, primitive: str, detail: str, confidence: str = "high") -> None:
        items.append(
            make_discovery(
                source="config",
                location=f"{location}:{line}",
                primitive=primitive,
                detail=detail,
                internet_facing=True,
                confidence=confidence,
            )
        )

    silent: list[int] = []  # contexts that leave the groups to Envoy's default
    for context in read_contexts(text):
        settings = context.settings
        oldest = settings.get("tls_minimum_protocol_version")
        if oldest and oldest.words and oldest.words[0] in ("TLSv1_0", "TLSv1_1"):
            add(oldest.line, "sha-1", f"Envoy tls_minimum_protocol_version allows deprecated `{oldest.words[0]}`")
        suites = settings.get("cipher_suites")
        if suites:
            for primitive, why in parse_cipher_list(":".join(suites.words)):
                add(suites.line, primitive, f"Envoy cipher_suites: {why}")
        policy = settings.get("compliance_policies")
        newest = settings.get("tls_maximum_protocol_version")
        groups = settings.get("ecdh_curves")
        if policy and "CNSA2_202603" in policy.words:
            add(policy.line, "ml-kem-1024", "Envoy compliance policy `CNSA2_202603` allows only ML-KEM-1024")
        elif policy and "FIPS_202205" in policy.words:
            add(policy.line, "ecdh", "Envoy compliance policy `FIPS_202205` allows only P-256 and P-384, so no hybrid group")
        elif newest and newest.words and newest.words[0] in ("TLSv1_0", "TLSv1_1", "TLSv1_2"):
            add(newest.line, "ecdh", f"Envoy stops at `{newest.words[0]}`, and hybrid key exchange needs TLS 1.3")
        elif groups and groups.words:
            named = read_groups("Envoy ecdh_curves", " ".join(groups.words).replace("|", " "), f"{location}:{groups.line}")
            items.extend(note_fallbacks(named))
        else:
            silent.append(context.context.line)
    if silent:
        more = f", and so do {len(silent) - 1} more in this file" if len(silent) > 1 else ""
        add(
            silent[0],
            "ecdh",
            f"Envoy TLS context names no ecdh_curves{more}; hybrid X25519MLKEM768 is the default only from Envoy 1.40",
            "low",
        )
    return items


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

        elif res_type in ("aws_lb_listener", "aws_alb_listener"):
            pol_m = re.search(r'ssl_policy\s*=\s*"([^"]+)"', block)
            serves_tls = re.search(r'(?m)^[^\S\n]*protocol\s*=\s*"(?:HTTPS|TLS)"', block)
            if pol_m:
                items.append(_elb_item(pol_m.group(1), f"Terraform `{res_type}`", loc))
            elif serves_tls and not re.search(r"(?m)^[^\S\n]*ssl_policy\s*=", block):
                items.append(_elb_item(None, f"Terraform `{res_type}`", loc))

        elif res_type == "aws_cloudfront_distribution":
            for match_ver in re.finditer(r'minimum_protocol_version\s*=\s*"([^"]+)"', block):
                items.append(_cloudfront_item(match_ver.group(1), f"Terraform `{res_type}`", loc))

        elif res_type == "google_compute_ssl_policy":
            deferred = re.search(r'post_quantum_key_exchange\s*=\s*"DEFERRED"', block)
            old = re.search(r'min_tls_version\s*=\s*"(TLS_1_[01])"', block)
            if old:
                items.append(
                    make_discovery(
                        source="cloud_iac",
                        location=loc,
                        primitive="sha-1",
                        detail=f"Terraform `{res_type}` allows deprecated TLS (`{old.group(1)}`)",
                        internet_facing=True,
                    )
                )
            items.append(
                make_discovery(
                    source="cloud_iac",
                    location=loc,
                    primitive="ecdh" if deferred else "x25519mlkem768",
                    detail=(
                        f"Terraform `{res_type}` puts hybrid X25519MLKEM768 off until October 2027"
                        if deferred
                        else f"Terraform `{res_type}` allows hybrid X25519MLKEM768 (the default since October 2026)"
                    ),
                    internet_facing=True,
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
                pol = props.get("SslPolicy")
                if isinstance(pol, str) and pol:
                    items.append(_elb_item(pol, "CloudFormation listener", loc))
                elif pol is None and props.get("Protocol") in ("HTTPS", "TLS"):
                    items.append(_elb_item(None, "CloudFormation listener", loc))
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
            pol, where = m_pol.group(1), "CloudFormation"
            if stripped.startswith("SslPolicy"):
                items.append(_elb_item(pol, f"{where} listener", f"{location}:{line_no}"))
            else:
                items.append(_cloudfront_item(pol, f"{where} distribution", f"{location}:{line_no}"))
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

            prim = {"RSA": "rsa", "ECDSA": "ecdsa", "ED25519": "ed25519", "MLDSA": f"ml-dsa-{size or 44}"}.get(
                alg, alg.lower()
            )
            notes: list[str] = []
            if size is not None and alg != "MLDSA":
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
        return [*_scan_cloudformation(text, location, suffix), *_scan_envoy(text, location)]
    if suffix in (".yaml", ".yml"):
        items = _scan_cloudformation(text, location, suffix)
        items.extend(_scan_k8s_cert_manager(text, location))
        items.extend(_scan_envoy(text, location))
        return items
    return []
