"""Audit report aggregation and rendering (text, Markdown, JSON)."""

from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Any

from . import AUDIT_SCHEMA_VERSION, ORGANIZATION, __version__
from .agility import AgilityAssessment, compute_crypto_agility
from .inventory import SuppressedFinding
from .policy import PolicyEvaluation
from .risk import Priority, RemediationItem, compute_readiness_score
from .scan import ScanResult
from .ssh import SSHProbeResult
from .tls import TLSProbeResult, is_hybrid_pqc_group


@dataclass(frozen=True)
class AuditReport:
    environment: ScanResult
    data_lifetime_years: float
    quantum_horizon_years: float
    plan: tuple[RemediationItem, ...]
    scanned_paths: tuple[str, ...] = ()
    tls_probes: tuple[TLSProbeResult, ...] = ()
    ssh_probes: tuple[SSHProbeResult, ...] = ()
    suppressed_findings: tuple[SuppressedFinding, ...] = ()
    policy_evaluation: PolicyEvaluation | None = None

    def summary_counts(self) -> dict[str, int]:
        counts = {p.value: 0 for p in Priority}
        for entry in self.plan:
            counts[entry.priority.value] += 1
        return counts

    def readiness_score_and_grade(self) -> tuple[int, str]:
        return compute_readiness_score(self.plan)

    def crypto_agility(self) -> AgilityAssessment:
        return compute_crypto_agility(
            self.plan,
            tls_probes=self.tls_probes,
            ssh_probes=self.ssh_probes,
        )

    def to_dict(self) -> dict[str, Any]:
        score, grade = self.readiness_score_and_grade()
        agility = self.crypto_agility()
        payload: dict[str, Any] = {
            "schema_version": AUDIT_SCHEMA_VERSION,
            "tool": "pqaudit",
            "organization": ORGANIZATION,
            "version": __version__,
            "readiness": {"score": score, "grade": grade},
            "crypto_agility": agility.to_dict(),
            "parameters": {
                "data_lifetime_years": self.data_lifetime_years,
                "quantum_horizon_years": self.quantum_horizon_years,
                "scanned_paths": list(self.scanned_paths),
            },
            "environment": self.environment.to_dict(),
            "tls_probes": [probe.to_dict() for probe in self.tls_probes],
            "ssh_probes": [probe.to_dict() for probe in self.ssh_probes],
            "summary": self.summary_counts(),
            "remediation_plan": [entry.to_dict() for entry in self.plan],
            "suppressed_findings": [s.to_dict() for s in self.suppressed_findings],
        }
        if self.policy_evaluation is not None:
            payload["policy"] = self.policy_evaluation.to_dict()
        return payload


def exceeds_fail_threshold(
    plan: tuple[RemediationItem, ...],
    fail_on: str | None,
) -> bool:
    """Return True if any remediation item meets or exceeds the given priority threshold."""
    if not fail_on:
        return False
    threshold = Priority[fail_on.upper()]
    return any(entry.priority.rank <= threshold.rank for entry in plan)


def fails_pq_kex_policy(
    tls_probes: tuple[TLSProbeResult, ...] = (),
    ssh_probes: tuple[SSHProbeResult, ...] = (),
) -> bool:
    """Return True if any probed live TLS or SSH endpoint lacks hybrid/pure PQC key exchange."""
    for probe in tls_probes:
        if probe.error:
            return True
        if probe.hybrid_pqc_supported is True or is_hybrid_pqc_group(probe.negotiated_group):
            continue
        return True
    for probe in ssh_probes:
        if probe.error or not probe.pq_kex_supported:
            return True
    return False


def render_json(report: AuditReport) -> str:
    return json.dumps(report.to_dict(), indent=2)


def render_text(report: AuditReport) -> str:
    counts = report.summary_counts()
    lines: list[str] = [
        f"pqaudit Post-Quantum Readiness Audit (v{__version__}, {ORGANIZATION})",
        "=" * 64,
        f"Python: {report.environment.python_version}",
    ]
    if report.environment.openssl_version:
        lines.append(f"SSL library: {report.environment.openssl_version}")
    lines.append(
        f"Risk model: data lifetime {report.data_lifetime_years:g}y | "
        f"quantum horizon {report.quantum_horizon_years:g}y"
    )
    if report.scanned_paths:
        lines.append(f"Scanned paths: {', '.join(report.scanned_paths)}")

    for probe in report.tls_probes:
        prefix = f"{probe.starttls}://" if probe.starttls else ""
        if probe.error:
            lines.append(f"TLS probe {prefix}{probe.host}:{probe.port}: ERROR ({probe.error})")
        else:
            group_note = f" | group: {probe.negotiated_group}" if probe.negotiated_group else ""
            srv_note = f" | server: {probe.server_hint}" if probe.server_hint else ""
            drop_note = " | WARNING: ML-KEM ClientHello middlebox drop" if probe.middlebox_intolerance else ""
            lines.append(
                f"TLS probe {prefix}{probe.host}:{probe.port}: "
                f"{probe.protocol or 'unknown'} / {probe.cipher_name or 'unknown'}"
                f"{group_note}{srv_note}{drop_note}"
            )

    for probe in report.ssh_probes:
        if probe.error:
            lines.append(f"SSH probe ssh://{probe.host}:{probe.port}: ERROR ({probe.error})")
        else:
            kex_note = (
                f"PQ KEX: {', '.join(probe.pq_kex_algorithms)}"
                if probe.pq_kex_supported
                else "classical KEX only (no ML-KEM/sntrup)"
            )
            lines.append(
                f"SSH probe ssh://{probe.host}:{probe.port}: "
                f"{probe.banner or 'SSH-2.0'} | {kex_note}"
            )

    score, grade = report.readiness_score_and_grade()
    agility = report.crypto_agility()
    lines.append("")
    lines.append(f"Readiness Score: {score}/100 (Grade {grade})")
    lines.append(f"Crypto-Agility Score: {agility.score}/100 (Grade {agility.grade})")
    if report.policy_evaluation is not None:
        pe = report.policy_evaluation
        status = "PASS" if pe.passed else "FAIL"
        lines.append(
            f"Compliance Policy: {pe.policy_name} [{status}] "
            f"(violations={len(pe.violations)}, warnings={len(pe.warnings)}, deadline={pe.deadline})"
        )
    lines.append(
        "Summary: "
        f"P0={counts['P0']}  P1={counts['P1']}  P2={counts['P2']}  "
        f"P3={counts['P3']}  OK={counts['OK']}"
    )
    lines.append("")

    actionable = [entry for entry in report.plan if entry.priority is not Priority.OK]
    acceptable = [entry for entry in report.plan if entry.priority is Priority.OK]

    if not actionable:
        lines.append("No actionable quantum-readiness findings.")
    else:
        lines.append("Prioritised Remediation Plan (quickest high-risk wins first):")
        for idx, entry in enumerate(actionable, start=1):
            d = entry.item
            hndl_tag = " [HNDL]" if entry.hndl_at_risk else ""
            lines.append(
                f"  {idx}. [{entry.priority.label}{hndl_tag}] {d.finding.primitive} "
                f"at {d.location} ({d.source})"
            )
            lines.append(f"     Detail: {d.detail}")
            lines.append(f"     Why:    {entry.reason}")
            lines.append(f"     Effort: {entry.effort.estimate}")
            lines.append(f"     Action: {entry.next_step}")

    if acceptable:
        lines.append("")
        lines.append(f"Acceptable / Post-Quantum Ready ({len(acceptable)}):")
        for entry in acceptable:
            d = entry.item
            lines.append(f"  - {d.finding.primitive} at {d.location} ({d.detail})")

    if agility.signals:
        lines.append("")
        lines.append(f"Crypto-Agility Signals ({len(agility.signals)}):")
        for sig in agility.signals:
            lines.append(f"  - [{sig.severity.upper()}] {sig.code} (-{sig.deduction}): {sig.summary}")
            lines.append(f"    Guidance: {sig.guidance}")

    if report.policy_evaluation is not None:
        pe = report.policy_evaluation
        if pe.violations:
            lines.append("")
            lines.append(f"Policy Violations ({len(pe.violations)}):")
            for v in pe.violations:
                lines.append(f"  - [DENY] {v.rule} ({v.primitive} at {v.location}): {v.message}")
        if pe.warnings:
            lines.append("")
            lines.append(f"Policy Warnings ({len(pe.warnings)}):")
            for w in pe.warnings:
                lines.append(f"  - [WARN] {w.rule} ({w.primitive} at {w.location}): {w.message}")

    if report.suppressed_findings:
        lines.append("")
        lines.append(f"Suppressed Findings Audit Trail ({len(report.suppressed_findings)}):")
        for sup in report.suppressed_findings:
            lines.append(
                f"  - {sup.primitive} at {sup.location} (reason: {sup.reason})"
            )

    return "\n".join(lines)


def render_markdown(report: AuditReport) -> str:
    counts = report.summary_counts()
    lines: list[str] = [
        f"# pqaudit: Post-Quantum Readiness Audit (v{__version__})",
        "",
        f"> Powered by **{ORGANIZATION}**",
        "",
        "## Scope & Parameters",
        "",
        f"- **Python:** `{report.environment.python_version}`",
        f"- **SSL library:** `{report.environment.openssl_version or 'unavailable'}`",
        f"- **Data confidentiality lifetime (X):** `{report.data_lifetime_years:g}` years",
        f"- **Quantum horizon estimate (Z):** `{report.quantum_horizon_years:g}` years",
    ]
    if report.scanned_paths:
        lines.append(f"- **Scanned paths:** {', '.join(f'`{p}`' for p in report.scanned_paths)}")
    if report.tls_probes:
        probe_summary = ", ".join(
            f"`{p.host}:{p.port}` ({p.protocol or 'error'}"
            f"{', ' + p.negotiated_group if p.negotiated_group else ''})"
            for p in report.tls_probes
        )
        lines.append(f"- **TLS endpoints:** {probe_summary}")
    if report.ssh_probes:
        ssh_summary = ", ".join(
            f"`ssh://{p.host}:{p.port}` ({'PQ KEX' if p.pq_kex_supported else ('error' if p.error else 'classical KEX')})"
            for p in report.ssh_probes
        )
        lines.append(f"- **SSH endpoints:** {ssh_summary}")

    score, grade = report.readiness_score_and_grade()
    agility = report.crypto_agility()
    lines.extend([
        "",
        "## Executive Summary",
        "",
        f"**Post-Quantum Readiness Score:** `{score}/100` (**Grade {grade}**)",
        f"**Crypto-Agility Score:** `{agility.score}/100` (**Grade {agility.grade}**)",
        "",
        "| Priority | Count | Meaning |",
        "|---|---:|---|",
        f"| **P0** | {counts['P0']} | Immediate (classically broken or active internet-facing HNDL) |",
        f"| **P1** | {counts['P1']} | Near-term (Shor-broken or HNDL-exposed assets) |",
        f"| **P2** | {counts['P2']} | Planned (scheduled migration or manual review) |",
        f"| **P3** | {counts['P3']} | Monitor (Grover-weakened, short-lived data) |",
        f"| **OK** | {counts['OK']} | Acceptable / post-quantum ready |",
        "",
        "## Prioritised Remediation Plan",
        "",
    ])

    actionable = [entry for entry in report.plan if entry.priority is not Priority.OK]
    if not actionable:
        lines.append("No actionable quantum-readiness findings were detected.")
    else:
        lines.extend([
            "| # | Priority | Asset | Primitive | Exposure | Effort | Recommended Action |",
            "|---:|---|---|---|---|---|---|",
        ])
        for idx, entry in enumerate(actionable, start=1):
            d = entry.item
            hndl = " (HNDL)" if entry.hndl_at_risk else ""
            lines.append(
                f"| {idx} | **{entry.priority.value}**{hndl} | `{d.location}` | "
                f"{d.finding.primitive} | `{d.finding.exposure.value}` | "
                f"{entry.effort.value.capitalize()} | {entry.next_step} |"
            )

    acceptable = [entry for entry in report.plan if entry.priority is Priority.OK]
    if acceptable:
        lines.extend([
            "",
            "## Post-Quantum Ready / Acceptable Assets",
            "",
        ])
        for entry in acceptable:
            d = entry.item
            lines.append(f"- **{d.finding.primitive}** (`{d.location}`): {d.detail}")

    if agility.signals:
        lines.append("")
        lines.append(f"Crypto-Agility Signals ({len(agility.signals)}):")
        for sig in agility.signals:
            lines.append(f"  - [{sig.severity.upper()}] {sig.code} (-{sig.deduction}): {sig.summary}")
            lines.append(f"    Guidance: {sig.guidance}")

    if report.policy_evaluation is not None:
        pe = report.policy_evaluation
        status = "PASS" if pe.passed else "FAIL"
        lines.extend([
            "",
            f"## Compliance Policy: {pe.policy_name} ({status})",
            "",
            f"- **Authority:** {pe.authority}",
            f"- **Deadline:** {pe.deadline}",
            f"- **Violations:** {len(pe.violations)} | **Warnings:** {len(pe.warnings)}",
        ])
        if pe.violations:
            lines.extend(["", "| Severity | Rule | Asset | Primitive | Message |", "|---|---|---|---|---|"])
            for v in pe.violations:
                lines.append(f"| **DENY** | `{v.rule}` | `{v.location}` | {v.primitive} | {v.message} |")
        if pe.warnings:
            lines.extend(["", "| Severity | Rule | Asset | Primitive | Message |", "|---|---|---|---|---|"])
            for w in pe.warnings:
                lines.append(f"| WARN | `{w.rule}` | `{w.location}` | {w.primitive} | {w.message} |")

    if report.suppressed_findings:
        lines.extend([
            "",
            f"## Suppressed Findings Audit Trail ({len(report.suppressed_findings)})",
            "",
            "| Asset | Primitive | Suppression Reason | Detail |",
            "|---|---|---|---|",
        ])
        for sup in report.suppressed_findings:
            lines.append(
                f"| `{sup.location}` | {sup.primitive} | {sup.reason} | {sup.detail} |"
            )

    return "\n".join(lines)
