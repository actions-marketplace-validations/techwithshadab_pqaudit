"""Fixes for TLS settings kept as code, and the steps that take a person.

Covers Terraform, CloudFormation, Envoy and cert-manager.

A setting that can be changed without replacing anything becomes a patch. One that would
replace a key or needs a decision, such as moving a signing key to ML-DSA, becomes a manual
step with the text to use, the reason it is not done for you, and the page it comes from.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import PurePath
import re
from typing import Any

from .envoytls import Setting, is_envoy, read_contexts
from .ipsec import connections_without_mlkem, is_ipsec


_AWS_ELB_DOC = (
    "https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html"
)
_RECOMMENDED = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
_RECOMMENDED_FIPS = "ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09"
OLD_CLOUDFRONT = frozenset({"SSLv3", "TLSv1", "TLSv1_2016", "TLSv1.1_2016"})
_ENVOY_CURVES = "[X25519MLKEM768, X25519, P-256, P-384]"


@dataclass(frozen=True)
class ElbPolicy:
    """What the name of an AWS load balancer TLS policy says about it."""

    name: str
    hybrid: bool
    tls13: bool
    oldest: str
    better: str | None


def read_elb_policy(name: str) -> ElbPolicy | None:
    """Read an `ELBSecurityPolicy-...` name, and find the hybrid policy closest to it."""
    if not name.startswith("ELBSecurityPolicy-"):
        return None
    rest = name[len("ELBSecurityPolicy-") :]
    match = re.match(r"(?:TLS13|TLS|FS)-1-([0-3])-", rest)
    oldest = f"1.{match[1]}" if match else "1.0"
    hybrid = "-PQ-" in name
    better: str | None = None
    if "RFC9151" in name:
        better = None  # AWS has no hybrid version of these. Its CNSA 2.0 policies are the nearest.
    elif oldest in ("1.0", "1.1"):
        better = _RECOMMENDED_FIPS if "-FIPS-" in name else _RECOMMENDED
    elif not hybrid:
        newer = re.fullmatch(r"(ELBSecurityPolicy-TLS13-1-[23](?:-Res|-Ext[0-2])?)(-FIPS)?-20\d\d-\d\d", name)
        better = f"{newer[1]}{newer[2] or ''}-PQ-2025-09" if newer else _RECOMMENDED
    return ElbPolicy(name, hybrid, rest.startswith("TLS13-"), oldest, better)


def sniff_iac(name: str, text: str) -> str | None:
    """Tell Terraform, CloudFormation and Envoy files this module can patch from other files."""
    suffix = PurePath(name).suffix.lower()
    if suffix == ".tf":
        return "terraform" if re.search(r'resource\s+"(?:aws_lb_listener|aws_alb_listener|aws_cloudfront_distribution|google_compute_ssl_policy)"', text) else None
    if suffix in (".yaml", ".yml"):
        if is_envoy(text):
            return "envoy"
        if "AWS::" in text and re.search(r"\b(?:SslPolicy|MinimumProtocolVersion)\s*:", text):
            return "cloudformation"
    if suffix == ".json" and is_envoy(text):
        return "envoy"
    if suffix in (".json", ".template") and "AWS::" in text and re.search(r'"(?:SslPolicy|MinimumProtocolVersion)"', text):
        return "cloudformation"
    return None


def terraform_blocks(text: str, kinds: str) -> list[tuple[str, str, int, int]]:
    """Return (type, name, start, end) of the body of each `resource` of one of these types."""
    heads = list(re.finditer(rf'resource\s+"({kinds})"\s+"([^"\n]+)"\s*\{{', text))
    pairs: dict[int, int] = {}
    stack: list[int] = []
    if heads:
        for match in re.finditer(r"[{}]", text):
            if match.group() == "{":
                stack.append(match.start())
            elif stack:
                pairs[stack.pop()] = match.start()
    found: list[tuple[str, str, int, int]] = []
    for index, head in enumerate(heads):
        limit = heads[index + 1].start() if index + 1 < len(heads) else len(text)
        found.append((head[1], head[2], head.end(), min(pairs.get(head.end() - 1, limit), limit)))
    return found


def _elb_change(policy: ElbPolicy) -> str:
    dropped = f", which also drops TLS {'1.0 and 1.1' if policy.oldest == '1.0' else '1.1'}" if policy.oldest < "1.2" else ""
    return f"Use the hybrid ML-KEM load balancer policy `{policy.better}` instead of `{policy.name}`{dropped}"


def patch_cloud_tls(text: str, *, terraform: bool) -> tuple[str, list[str]]:
    """Move AWS and Google load balancers to a hybrid policy. Nothing is replaced, only updated in place."""
    changes: list[str] = []
    edits: list[tuple[int, int, str]] = []

    def policy(start: int, name: str) -> None:
        found = read_elb_policy(name)
        if found and found.better:
            edits.append((start, start + len(name), found.better))
            changes.append(_elb_change(found))

    def cloudfront(start: int, version: str) -> None:
        if version in OLD_CLOUDFRONT:
            edits.append((start, start + len(version), "TLSv1.2_2021"))
            changes.append(f"Raise the CloudFront minimum from `{version}` to `TLSv1.2_2021`")

    if not terraform:
        for match in re.finditer(r"""\bSslPolicy["']?[^\S\n]*:[^\S\n]*["']?(ELBSecurityPolicy-[\w-]+)""", text):
            policy(match.start(1), match[1])
        for match in re.finditer(r"""\bMinimumProtocolVersion["']?[^\S\n]*:[^\S\n]*["']?([\w.]+)""", text):
            cloudfront(match.start(1), match[1])
    else:
        kinds = "aws_lb_listener|aws_alb_listener|aws_cloudfront_distribution|google_compute_ssl_policy"
        for kind, _, start, end in terraform_blocks(text, kinds):
            block = text[start:end]
            if kind.endswith("_listener"):
                named = re.search(r'(?m)^[^\S\n]*ssl_policy[^\S\n]*=[^\S\n]*"([^"\n]*)"', block)
                served = re.search(r'(?m)^([^\S\n]*)protocol[^\S\n]*=[^\S\n]*"(?:HTTPS|TLS)"[^\n]*$', block)
                if named:
                    policy(start + named.start(1), named[1])
                elif served and not re.search(r"(?m)^[^\S\n]*ssl_policy[^\S\n]*=", block):
                    place = start + served.end()
                    edits.append((place, place, f'\n{served[1]}ssl_policy = "{_RECOMMENDED}"'))
                    changes.append(
                        f"Name the hybrid ML-KEM load balancer policy `{_RECOMMENDED}` "
                        "(without one the listener gets `ELBSecurityPolicy-2016-08`)"
                    )
            elif kind == "aws_cloudfront_distribution":
                for match in re.finditer(r'(?m)^[^\S\n]*minimum_protocol_version[^\S\n]*=[^\S\n]*"([^"\n]+)"', block):
                    cloudfront(start + match.start(1), match[1])
            else:
                match = re.search(r'(?m)^[^\S\n]*post_quantum_key_exchange[^\S\n]*=[^\S\n]*"(DEFERRED)"', block)
                if match:
                    edits.append((start + match.start(1), start + match.end(1), "ENABLED"))
                    changes.append("Turn on hybrid ML-KEM in google_compute_ssl_policy (it was deferred to October 2027)")
                match = re.search(r'(?m)^[^\S\n]*min_tls_version[^\S\n]*=[^\S\n]*"(TLS_1_[01])"', block)
                if match:
                    edits.append((start + match.start(1), start + match.end(1), "TLS_1_2"))
                    changes.append(f"Raise the Google load balancer minimum from {match[1]} to TLS_1_2")

    return apply_edits(text, edits), changes


def patch_envoy(text: str, *, hybrid: bool) -> tuple[str, list[str]]:
    """Put X25519MLKEM768 first in every Envoy TLS context, and drop TLS 1.0 and 1.1."""
    edits: list[tuple[int, int, str]] = []
    changes: list[str] = []

    def replace_version(setting: Setting, new: str, says: str) -> None:
        old = setting.words[0]
        at = text.index(old, setting.value_start)
        edits.append((at, at + len(old), new))
        changes.append(says)

    def add_inside(parent: Setting, key: str, value: str, says: str) -> None:
        """Write one more key as the first one under a parent, in the style the parent has."""
        body = text[parent.value_start : parent.value_end]
        if parent.flow:  # { ... }, or JSON, where every name needs quotes
            json_style = parent.quoted or re.match(r"\{\s*\"", body) is not None
            name, value = (f'"{key}"', _as_json(value)) if json_style else (key, value)
            gap = re.match(r"\{(\s*)", body)
            space = gap[1] if gap and gap[1] else ""
            comma = "" if re.fullmatch(r"\{\s*\}?", body) else "," if space else ", "
            edits.append((parent.value_start + 1, parent.value_start + 1, f"{space}{name}: {value}{comma}"))
        else:
            child = re.search(r"(?m)^([ ]+)(?=[^\s#])", body)
            width = len(child[1]) if child else 0
            newline = text.find("\n", parent.value_start)
            if not child or newline < 0:
                return
            line = f"{' ' * width}{key}: {value}\n"
            if value.startswith("\n"):
                line = f"{' ' * width}{key}:\n{' ' * width}  {value.strip()}\n"
            edits.append((newline + 1, newline + 1, line))
        changes.append(says)

    for context in read_contexts(text):
        settings, params = context.settings, context.params
        oldest = settings.get("tls_minimum_protocol_version")
        if oldest and oldest.words and oldest.words[0] in ("TLSv1_0", "TLSv1_1"):
            replace_version(oldest, "TLSv1_2", "Raise Envoy tls_minimum_protocol_version to TLSv1_2")
        if not hybrid or "compliance_policies" in settings:
            continue
        newest = settings.get("tls_maximum_protocol_version")
        if newest and newest.words and newest.words[0] in ("TLSv1_0", "TLSv1_1", "TLSv1_2"):
            says = "Raise Envoy tls_maximum_protocol_version to TLSv1_3 (hybrid key exchange needs TLS 1.3)"
            replace_version(newest, "TLSv1_3", says)
        groups = settings.get("ecdh_curves")
        if groups and groups.words:
            if any("mlkem" in name.lower() for name in groups.words):
                continue
            first = re.compile(r"[\"']?" + re.escape(groups.words[0])).search(text, groups.value_start)
            if first is None:
                continue
            quote = first[0][0] if first[0][0] in "\"'" else ""
            name = f"{quote}X25519MLKEM768{quote}"
            if groups.flow:
                edits.append((first.start(), first.start(), f"{name}, "))
            else:
                dash = text.rfind("\n", 0, first.start()) + 1
                edits.append((dash, dash, f"{text[dash : first.start()]}{name}\n"))
            changes.append("Put X25519MLKEM768 first in Envoy ecdh_curves")
        elif params is not None and not groups:
            says = f"Add hybrid post-quantum ecdh_curves to Envoy tls_params ({_ENVOY_CURVES[1:-1]})"
            add_inside(params, "ecdh_curves", _ENVOY_CURVES, says)
        elif params is None:
            says = f"Add hybrid post-quantum ecdh_curves to Envoy TLS context ({_ENVOY_CURVES[1:-1]})"
            inner = f"ecdh_curves: {_ENVOY_CURVES}"
            add_inside(context.context, "tls_params", f"{{{inner}}}" if context.context.flow else f"\n{inner}", says)

    return (apply_edits(text, edits), changes) if edits else (text, [])


def _as_json(value: str) -> str:
    """`{ecdh_curves: [X25519, P-256]}` with quotes around every name."""
    return re.sub(r"[\w-]+", lambda m: f'"{m[0]}"', value)


def apply_edits(text: str, edits: list[tuple[int, int, str]]) -> str:
    """Replace each (start, end) with its new text."""
    out: list[str] = []
    done = 0
    for begin, finish, new in sorted(edits):
        out += [text[done:begin], new]
        done = finish
    return "".join(out) + text[done:]


@dataclass(frozen=True)
class ManualStep:
    """A fix that needs a person: what to write, why it is not written for you, and the source."""

    location: str
    title: str
    why_manual: str
    snippet: str
    source: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "location": self.location,
            "title": self.title,
            "why_manual": self.why_manual,
            "snippet": self.snippet,
            "source": self.source,
        }


_CERT_MANAGER_STEP = """\
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: {name}-mldsa
spec:
  secretName: {name}-mldsa    # a new Secret, so the current one keeps working
  dnsNames: [example.internal]
  issuerRef:
    name: mldsa-ca            # a CA issuer whose own key is ML-DSA too
  privateKey:
    algorithm: MLDSA
    size: 65                  # 44, 65 or 87
  usages:
    - digital signature
    - server auth"""


def manual_steps(name: str, text: str, location: str) -> list[ManualStep]:
    """List the fixes in one file that would replace a key or need a decision first."""
    steps: list[ManualStep] = []
    suffix = PurePath(name).suffix.lower()
    if "postgresql.conf" in name.lower():
        on = re.search(r"(?im)^[^\S\n]*ssl[^\S\n]*=[^\S\n]*['\"]?(?:on|true|yes|1)\b", text)
        if on and not re.search(r"(?im)^[^\S\n]*(?:#?[^\S\n]*ssl_groups[^\S\n]*=|ssl_ecdh_curve[^\S\n]*=[^#\n]*:)", text):
            steps.append(ManualStep(
                f"{location}:{text.count(chr(10), 0, on.start()) + 1}",
                "Turn on hybrid key exchange, which takes PostgreSQL 18 or newer",
                "This file does not name ssl_groups, the setting that came with PostgreSQL 18, and an older server "
                "refuses to start on it. PostgreSQL 18 does not use a hybrid group until you list one.",
                "ssl_groups = 'X25519MLKEM768:X25519:prime256v1'   # PostgreSQL 18, with OpenSSL 3.5",
                "https://www.postgresql.org/docs/18/runtime-config-connection.html",
            ))
    if is_envoy(text):
        for context in read_contexts(text):
            policy = context.settings.get("compliance_policies")
            if policy and "FIPS_202205" in policy.words:
                steps.append(ManualStep(
                    f"{location}:{policy.line}",
                    "Decide what replaces the FIPS_202205 policy, which rules out hybrid key exchange",
                    "This policy lets Envoy use only P-256 and P-384, whatever ecdh_curves says. Removing it is a "
                    "compliance decision, so no patch does it. NIST SP 800-227 describes combining ML-KEM with a "
                    "classical key exchange. CNSA2_202603 (Envoy 1.39 or newer) is the strict choice: clients without "
                    "ML-KEM-1024 can no longer connect.",
                    "tls_params:\n  tls_minimum_protocol_version: TLSv1_2\n"
                    "  ecdh_curves: [X25519MLKEM768, P-256, P-384]\n"
                    "  # or, for clients that all support it:\n  # compliance_policies: [CNSA2_202603]",
                    "https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/transport_sockets/tls/v3/common.proto",
                ))
    kind = is_ipsec(text)
    missing = connections_without_mlkem(text) if kind else []
    if missing:
        first = missing[0]
        names = ", ".join(c.name[:60] for c in missing[:5]) + (f" and {len(missing) - 5} more" if len(missing) > 5 else "")
        named = first.get("proposals", "ike")
        kept = named.value.split(",")[0].strip().rstrip("!") if named and not first.ikev1 else ""
        old = first.ikev1 or not kept or kept == "default"
        steps.append(ManualStep(
            f"{location}:{named.line if named else first.line}",
            f"Add ML-KEM to the IKE key exchange of {names}",
            "Both ends have to support it, and pqaudit sees only this one: strongSwan 6.0 or Libreswan 5.4, or newer. "
            "The second proposal keeps the tunnel up while the other end still runs the old settings. Take it out "
            "once both ends have changed." + (" IKEv1 cannot do this, so move to IKEv2 first." if first.ikev1 else ""),
            f"version = 2\nproposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768, {'default' if old else kept}"
            if kind == "swanctl"
            else "keyexchange=ikev2\n# strongSwan 6.0 or newer:\n"
            f"ike=aes256gcm16-prfsha384-x25519-ke1_mlkem768,{'aes256-sha256-x25519' if old else kept}!\n"
            "# Libreswan 5.4 or newer:\nike=aes_gcm256-sha2_512;dh31;addke1=ml_kem_768,aes_gcm256-sha2_512;dh31",
            "https://strongswan.org/blog/2024/12/03/strongswan-6.0.0-released.html"
            if kind == "swanctl"
            else "https://github.com/libreswan/libreswan/blob/v5.4/CHANGES",
        ))
    if suffix == ".tf":
        for kind, resource, start, end in terraform_blocks(text, "aws_kms_key|google_kms_crypto_key"):
            block = text[start:end]
            where = f"{location}:{text.count(chr(10), 0, start) + 1} ({kind}.{resource})"
            if kind == "aws_kms_key":
                spec = re.search(r'(?m)^[^\S\n]*customer_master_key_spec[^\S\n]*=[^\S\n]*"((?:RSA|ECC)_\w+)"', block)
                signs = re.search(r'(?m)^[^\S\n]*key_usage[^\S\n]*=[^\S\n]*"SIGN_VERIFY"', block)
                if spec and signs:
                    steps.append(ManualStep(
                        where,
                        f"Sign with ML-DSA instead of {spec[1]}",
                        "Changing the key spec makes Terraform destroy this key and create another. Everything "
                        "that checks its signatures needs the new public key first, so add a second key, move "
                        "the signers and verifiers over, and retire this one last.",
                        f'resource "aws_kms_key" "{resource}_mldsa" {{\n'
                        '  customer_master_key_spec = "ML_DSA_65"   # CNSA 2.0 asks for ML_DSA_87\n'
                        '  key_usage                = "SIGN_VERIFY"\n}',
                        "https://docs.aws.amazon.com/kms/latest/developerguide/symm-asymm-choose-key-spec.html",
                    ))
                elif spec and spec[1].startswith("RSA"):
                    steps.append(ManualStep(
                        where,
                        f"Encrypt with a symmetric key instead of {spec[1]}",
                        "Data encrypted under this key has to be decrypted with it and encrypted again, and "
                        "Terraform would destroy the key first. Add the new key, re-encrypt, then retire this one.",
                        f'resource "aws_kms_key" "{resource}_aes" {{\n'
                        '  customer_master_key_spec = "SYMMETRIC_DEFAULT"   # AES-256-GCM\n'
                        '  key_usage                = "ENCRYPT_DECRYPT"\n}',
                        "https://docs.aws.amazon.com/kms/latest/developerguide/symm-asymm-choose-key-spec.html",
                    ))
            else:
                alg = re.search(r'(?m)^[^\S\n]*algorithm[^\S\n]*=[^\S\n]*"((?:RSA|EC)_SIGN_\w+)"', block)
                if alg:
                    steps.append(ManualStep(
                        where,
                        f"Sign with ML-DSA instead of {alg[1]}",
                        "A Cloud KMS key keeps the algorithm it was made with. Everything that checks its "
                        "signatures needs the new public key first, so run both keys side by side for a while.",
                        f'resource "google_kms_crypto_key" "{resource}_mldsa" {{\n'
                        "  # name and key_ring as before\n"
                        '  purpose = "ASYMMETRIC_SIGN"\n'
                        '  version_template {\n    algorithm = "PQ_SIGN_ML_DSA_65"\n  }\n}',
                        "https://cloud.google.com/kms/docs/algorithms",
                    ))
    elif suffix in (".yaml", ".yml") and re.search(r"(?m)^[^\S\n]*apiVersion:[^\S\n]*[\"']?cert-manager\.io/", text):
        offset = 0
        for document in re.split(r"(?m)^---[^\S\n]*$", text):
            kind = re.search(r"(?m)^kind:[^\S\n]*[\"']?Certificate[\"']?[^\S\n]*$", document)
            chosen = re.search(r"(?m)^[^\S\n]*algorithm:[^\S\n]*[\"']?(\w+)", document)
            current = chosen[1] if chosen else "RSA"
            if kind and current.upper() != "MLDSA":
                title = re.search(r"(?m)^[ ]+name:[^\S\n]*[\"']?([\w.-]+)", document)
                called = title[1] if title else "unnamed"
                anchor = chosen or kind
                line = offset + document.count("\n", 0, anchor.start()) + 1
                steps.append(ManualStep(
                    f"{location}:{line} (Certificate/{called})",
                    f"Try an ML-DSA certificate beside this {current} one, on a private CA",
                    "No public ACME CA issues ML-DSA certificates yet, and clients that cannot read one stop "
                    "connecting, so this needs a second Certificate and a test, not an edit to this one. "
                    "It takes cert-manager 1.22 or newer with the feature gate MLDSAPrivateKeys on for both the "
                    "controller and the webhook. It is also not the urgent part: recorded traffic is protected "
                    "by the key exchange, so give the server X25519MLKEM768 first.",
                    _CERT_MANAGER_STEP.format(name=called),
                    "https://github.com/cert-manager/cert-manager/blob/v1.22.0/design/20261007.mldsa-private-keys.md",
                ))
            offset += document.count("\n")
    return steps
