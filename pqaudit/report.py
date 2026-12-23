"""Audit report aggregation and rendering (text, Markdown, JSON, persona views)."""

from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Any

from . import AUDIT_SCHEMA_VERSION, ORGANIZATION, __version__
from .agility import AgilityAssessment, compute_crypto_agility
from .diff import DiffResult
from .inventory import SuppressedFinding
from .policy import PolicyEvaluation
from .policyrules import BASELINE
from .risk import (
    Priority,
    ReadinessAssessment,
    RemediationItem,
    UsageRole,
    compute_readiness_assessment,
)
from .scan import ScanResult
from .ssh import SSHProbeResult
from .tls import TLSProbeResult, describe_tls_probe


REPORT_VIEWS: tuple[str, ...] = ("developer", "executive", "auditor", "agent")


def _format_score(score: int | None, grade: str) -> str:
    if score is None:
        return "N/A (Unverified)"
    return f"{score}/100 (Grade {grade})"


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
    org_profile: str = "smb"
    target_type: str = "app"
    horizon_reason: str = ""
    baseline: DiffResult | None = None

    def horizon_text(self) -> str:
        """The horizon with where it comes from: `9y (the years left until 2035, ...)`."""
        reason = f" ({self.horizon_reason})" if self.horizon_reason else ""
        return f"{self.quantum_horizon_years:g}y{reason}"

    def summary_counts(self) -> dict[str, int]:
        counts = {p.value: 0 for p in Priority}
        for entry in self.plan:
            counts[entry.priority.value] += 1
        return counts

    def crypto_agility(self) -> AgilityAssessment:
        return compute_crypto_agility(
            self.plan,
            tls_probes=self.tls_probes,
            ssh_probes=self.ssh_probes,
        )

    def readiness_assessment(self) -> ReadinessAssessment:
        agility = self.crypto_agility()
        return compute_readiness_assessment(
            self.plan,
            target_type=self.target_type,
            agility_score=agility.score,
            tls_probe_count=len(self.tls_probes),
            ssh_probe_count=len(self.ssh_probes),
            paths_scanned=len(self.scanned_paths),
        )

    def readiness_score_and_grade(self) -> tuple[int | None, str]:
        assessment = self.readiness_assessment()
        return (assessment.score, assessment.grade)

    def to_dict(self) -> dict[str, Any]:
        assessment = self.readiness_assessment()
        agility = self.crypto_agility()
        payload: dict[str, Any] = {
            "schema_version": AUDIT_SCHEMA_VERSION,
            "tool": "pqaudit",
            "organization": ORGANIZATION,
            "version": __version__,
            "readiness": {
                "score": assessment.score,
                "grade": assessment.grade,
                "verified": assessment.verified,
            },
            "crypto_agility": agility.to_dict(),
            "coverage": assessment.coverage.to_dict(),
            "maturity": assessment.maturity.to_dict(),
            "score_waterfall": [s.to_dict() for s in assessment.waterfall],
            "what_if_quick_wins": [q.to_dict() for q in assessment.quick_wins],
            "parameters": {
                "data_lifetime_years": self.data_lifetime_years,
                "quantum_horizon_years": self.quantum_horizon_years,
                "quantum_horizon_reason": self.horizon_reason,
                "org_profile": self.org_profile,
                "target_type": self.target_type,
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
        if self.baseline is not None:
            payload["baseline"] = self.baseline.to_dict()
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
    *,
    require_mlkem: bool = False,
) -> bool:
    """Return True if any probed live TLS or SSH endpoint lacks post-quantum key exchange.

    With ``require_mlkem`` both checks demand FIPS 203 ML-KEM specifically.
    Without it, ``sntrup761x25519-sha512@openssh.com`` also satisfies the gate:
    it is genuinely post-quantum but is not a NIST standard, so it does not
    satisfy CNSA 2.0 or NIST IR 8547.

    A TLS server passes only if a client that offers both hybrid and classical
    groups ends up with a post-quantum one. Supporting hybrid but preferring a
    classical group fails. Certificate trust is reported separately and does not
    decide this gate.
    """
    for probe in tls_probes:
        if probe.error or not probe.pq_kex_negotiated:
            return True
        if require_mlkem and not probe.mlkem_kex_negotiated:
            return True
    for probe in ssh_probes:
        if probe.error:
            return True
        if require_mlkem:
            if not probe.mlkem_kex_supported:
                return True
        elif not probe.pq_kex_supported:
            return True
    return False


def render_json(report: AuditReport, *, view: str = "developer") -> str:
    if view == "agent":
        return render_agent_json(report)
    return json.dumps(report.to_dict(), indent=2)


def render_agent_json(report: AuditReport) -> str:
    """Render compact machine-actionable JSON for AI coding agents and MCP workflows."""
    assessment = report.readiness_assessment()
    agility = report.crypto_agility()
    actions: list[dict[str, Any]] = []
    for idx, entry in enumerate(
        (e for e in report.plan if e.priority is not Priority.OK and e.usage_role is not UsageRole.NON_SECURITY),
        start=1,
    ):
        d = entry.item
        loc_parts = d.location.rsplit(":", 1)
        file_path = loc_parts[0]
        line_no = int(loc_parts[1]) if len(loc_parts) == 2 and loc_parts[1].isdigit() else None
        actions.append(
            {
                "rank": idx,
                "priority": entry.priority.value,
                "effort": entry.effort.value,
                "hndl_at_risk": entry.hndl_at_risk,
                "usage_role": entry.usage_role.value,
                "qubit_tier": entry.qubit_tier.value,
                "confidence": d.confidence,
                "caraf_treatment": entry.caraf_treatment,
                "source": d.source,
                "file": file_path,
                "line": line_no,
                "primitive": d.finding.primitive,
                "safe_replacement": d.finding.replacement,
                "action": entry.next_step,
                "migration_safety_note": entry.migration_safety_note or None,
            }
        )

    payload: dict[str, Any] = {
        "schema_version": AUDIT_SCHEMA_VERSION,
        "view": "agent",
        "tool": "pqaudit",
        "version": __version__,
        "readiness": {
            "score": assessment.score,
            "grade": assessment.grade,
            "verified": assessment.verified,
        },
        "crypto_agility": agility.to_dict(),
        "coverage": assessment.coverage.to_dict(),
        "maturity": assessment.maturity.to_dict(),
        "score_waterfall": [s.to_dict() for s in assessment.waterfall],
        "what_if_quick_wins": [q.to_dict() for q in assessment.quick_wins],
        "summary": report.summary_counts(),
        "next_best_actions": actions,
    }
    if report.policy_evaluation is not None:
        payload["policy"] = report.policy_evaluation.to_dict()
    return json.dumps(payload, indent=2)


def render_text(report: AuditReport, *, view: str = "developer") -> str:
    if view == "agent":
        return render_agent_json(report)

    counts = report.summary_counts()
    assessment = report.readiness_assessment()
    agility = report.crypto_agility()
    cov = assessment.coverage
    mat = assessment.maturity

    lines: list[str] = [
        f"pqaudit Post-Quantum Readiness Audit (v{__version__})",
        "=" * 64,
        f"Python: {report.environment.python_version}",
    ]
    if report.environment.openssl_version:
        lines.append(f"SSL library: {report.environment.openssl_version}")
    lines.append(
        f"Risk model: data lifetime {report.data_lifetime_years:g}y | "
        f"quantum horizon {report.quantum_horizon_years:g}y | "
        f"profile={report.org_profile} | target={report.target_type}"
    )
    if report.horizon_reason:
        lines.append(f"Horizon:    {report.horizon_text()}")
    if report.scanned_paths:
        lines.append(f"Scanned paths: {', '.join(report.scanned_paths)}")

    for probe in report.tls_probes:
        prefix = f"{probe.starttls}://" if probe.starttls else ""
        if probe.error:
            lines.append(f"TLS probe {prefix}{probe.host}:{probe.port}: ERROR ({probe.error})")
        else:
            lines.append(f"TLS probe {prefix}{probe.host}:{probe.port}: {describe_tls_probe(probe)}")
            if probe.hybrid_gap:
                lines.append(f"  Why no hybrid: {probe.hybrid_gap}")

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
            if probe.hybrid_gap:
                lines.append(f"  Why no ML-KEM: {probe.hybrid_gap}")

    lines.append("")
    lines.append(f"Readiness Score:      {_format_score(assessment.score, assessment.grade)}")
    lines.append(f"Crypto-Agility Score: {_format_score(agility.score, agility.grade)}")
    lines.append(f"Coverage:             {cov.status.capitalize()} ({cov.score_pct}%) - {cov.summary}")
    lines.append(f"PQC Maturity Level:   {mat.level} ({mat.label}) -> {mat.next_milestone_action}")

    if report.policy_evaluation is not None:
        pe = report.policy_evaluation
        status = "PASS" if pe.passed else "FAIL"
        lines.append(
            f"Compliance Policy:    {pe.policy_name} [{status}] "
            f"(violations={len(pe.violations)}, warnings={len(pe.warnings)}, deadline={pe.deadline})"
        )
    lines.append(
        "Summary: "
        f"P0={counts['P0']}  P1={counts['P1']}  P2={counts['P2']}  "
        f"P3={counts['P3']}  OK={counts['OK']}"
    )
    if report.baseline is not None:
        lines.append(f"Since baseline: {report.baseline.summary_line()}")
        if report.baseline.added:
            lines.append("")
            lines.append(f"New since baseline ({len(report.baseline.added)}):")
            for change in report.baseline.added:
                lines.append(f"  + [{change.after_priority}] {change.primitive} at {change.location} ({change.source})")

    if assessment.waterfall:
        lines.append("")
        lines.append("Score Waterfall:")
        for step in assessment.waterfall:
            delta_s = f"{step.delta:+d}" if step.category != "base" else f" {step.delta}"
            lines.append(f"  {delta_s:>4}  {step.label} ({step.detail})")

    if assessment.quick_wins:
        lines.append("")
        lines.append("Top What-If Quick Wins (highest score gain per effort):")
        for qw in assessment.quick_wins:
            lines.append(
                f"  {qw.rank}. Fix {qw.priority} {qw.primitive} ({qw.affected_assets} asset(s), "
                f"effort={qw.effort}) -> +{qw.score_gain} pts "
                f"(projected {qw.projected_score}/100, Grade {qw.projected_grade}) [{qw.caraf_treatment}]"
            )

    if view != "executive":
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
                    f"at {d.location} ({d.source}, confidence={d.confidence}, role={entry.usage_role.value})"
                )
                lines.append(f"     Detail:    {d.detail}")
                lines.append(f"     Why:       {entry.reason}")
                lines.append(f"     Treatment: {entry.caraf_treatment} | Effort: {entry.effort.estimate}")
                lines.append(f"     Action:    {entry.next_step}")
                if entry.migration_safety_note:
                    lines.append(f"     Safety:    {entry.migration_safety_note}")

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
        if pe.rules:
            lines.append("")
            lines.append(f"Policy Rules ({pe.policy_name}):")
            for r in pe.rules:
                hits = f" ({r.count})" if r.count else ""
                own = " (a pqaudit check)" if r.rule.basis == BASELINE else ""
                lines.append(f"  {r.result.replace('_', ' ').upper():<11} {r.rule.asks}{hits} [{r.rule.source}{own}]")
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

    if report.suppressed_findings or view == "auditor":
        lines.append("")
        lines.append(f"Suppressed Findings Audit Trail ({len(report.suppressed_findings)}):")
        if not report.suppressed_findings:
            lines.append("  (none)")
        for sup in report.suppressed_findings:
            lines.append(f"  - {sup.primitive} at {sup.location} (reason: {sup.reason})")

    return "\n".join(lines)


def render_markdown(report: AuditReport, *, view: str = "developer") -> str:
    if view == "agent":
        return render_agent_json(report)

    counts = report.summary_counts()
    assessment = report.readiness_assessment()
    agility = report.crypto_agility()
    cov = assessment.coverage
    mat = assessment.maturity

    lines: list[str] = [
        f"# pqaudit: Post-Quantum Readiness Audit (v{__version__})",
        "",
        "## Scope & Parameters",
        "",
        f"- **Python:** `{report.environment.python_version}`",
        f"- **SSL library:** `{report.environment.openssl_version or 'unavailable'}`",
        f"- **Data confidentiality lifetime (X):** `{report.data_lifetime_years:g}` years",
        f"- **Planning horizon (Z):** `{report.quantum_horizon_years:g}` years"
        + (f", {report.horizon_reason}" if report.horizon_reason else ""),
        f"- **Org profile / Target type:** `{report.org_profile}` / `{report.target_type}`",
        f"- **Coverage:** `{cov.status}` (`{cov.score_pct}%`) - {cov.summary}",
    ]
    if report.scanned_paths:
        lines.append(f"- **Scanned paths:** {', '.join(f'`{p}`' for p in report.scanned_paths)}")
    if report.tls_probes:
        probe_summary = ", ".join(
            f"`{p.host}:{p.port}` ({p.error if p.error else describe_tls_probe(p).replace(' | ', ', ')})"
            for p in report.tls_probes
        )
        lines.append(f"- **TLS endpoints:** {probe_summary}")
    if report.ssh_probes:
        ssh_summary = ", ".join(
            f"`ssh://{p.host}:{p.port}` ({'PQ KEX' if p.pq_kex_supported else ('error' if p.error else 'classical KEX')})"
            for p in report.ssh_probes
        )
        lines.append(f"- **SSH endpoints:** {ssh_summary}")
    for host, probe in [
        *((f"{p.host}:{p.port}", p) for p in report.tls_probes),
        *((f"ssh://{p.host}:{p.port}", p) for p in report.ssh_probes),
    ]:
        if probe.hybrid_gap:
            lines.append(f"- **Why no hybrid at `{host}`:** {probe.hybrid_gap}")

    lines.extend([
        "",
        "## Executive Summary",
        "",
        f"- **Post-Quantum Readiness Score:** `{_format_score(assessment.score, assessment.grade)}`",
        f"- **Crypto-Agility Score:** `{_format_score(agility.score, agility.grade)}`",
        f"- **PQC Maturity Level:** `{mat.level}` (**{mat.label}**) - {mat.next_milestone_action}",
        "",
        "| Priority | Count | Meaning |",
        "|---|---:|---|",
        f"| **P0** | {counts['P0']} | Immediate (classically broken or active internet-facing HNDL) |",
        f"| **P1** | {counts['P1']} | Near-term (Shor-broken or HNDL-exposed assets) |",
        f"| **P2** | {counts['P2']} | Planned (scheduled migration or manual review) |",
        f"| **P3** | {counts['P3']} | Monitor (Grover-weakened, short-lived data) |",
        f"| **OK** | {counts['OK']} | Acceptable / post-quantum ready |",
    ])
    if report.baseline is not None:
        lines.extend(["", "## Since Baseline", "", f"{report.baseline.summary_line()}."])
        if report.baseline.added:
            lines.extend(["", "| New | Priority | Location |", "|---|---|---|"])
            for change in report.baseline.added:
                lines.append(f"| {change.primitive} | {change.after_priority} | `{change.location}` |")

    if assessment.waterfall:
        lines.extend([
            "",
            "## Score Waterfall",
            "",
            "| Points | Component | Detail |",
            "|---:|---|---|",
        ])
        for step in assessment.waterfall:
            delta_s = f"{step.delta:+d}" if step.category != "base" else f"{step.delta}"
            lines.append(f"| `{delta_s}` | {step.label} | {step.detail} |")

    if assessment.quick_wins:
        lines.extend([
            "",
            "## Top What-If Quick Wins",
            "",
            "| # | Action Target | Effort | Score Gain | Projected Score | CARAF Treatment |",
            "|---:|---|---|---:|---|---|",
        ])
        for qw in assessment.quick_wins:
            lines.append(
                f"| {qw.rank} | **{qw.priority}** {qw.primitive} ({qw.affected_assets} asset(s)) | "
                f"{qw.effort.capitalize()} | `+{qw.score_gain}` | "
                f"`{qw.projected_score}/100` (**{qw.projected_grade}**) | {qw.caraf_treatment} |"
            )

    if view != "executive":
        lines.extend(["", "## Prioritised Remediation Plan", ""])
        actionable = [entry for entry in report.plan if entry.priority is not Priority.OK]
        if not actionable:
            lines.append("No actionable quantum-readiness findings were detected.")
        else:
            lines.extend([
                "| # | Priority | Asset | Primitive | Role | Effort | Treatment | Recommended Action |",
                "|---:|---|---|---|---|---|---|---|",
            ])
            for idx, entry in enumerate(actionable, start=1):
                d = entry.item
                hndl = " (HNDL)" if entry.hndl_at_risk else ""
                lines.append(
                    f"| {idx} | **{entry.priority.value}**{hndl} | `{d.location}` | "
                    f"{d.finding.primitive} | `{entry.usage_role.value}` | "
                    f"{entry.effort.value.capitalize()} | {entry.caraf_treatment} | {entry.next_step} |"
                )

        acceptable = [entry for entry in report.plan if entry.priority is Priority.OK]
        if acceptable:
            lines.extend(["", "## Post-Quantum Ready / Acceptable Assets", ""])
            for entry in acceptable:
                d = entry.item
                lines.append(f"- **{d.finding.primitive}** (`{d.location}`): {d.detail}")

    if agility.signals:
        lines.append("")
        lines.append(f"## Crypto-Agility Signals ({len(agility.signals)})")
        lines.append("")
        for sig in agility.signals:
            lines.append(f"- **[{sig.severity.upper()}] `{sig.code}` (-{sig.deduction}):** {sig.summary} {sig.guidance}")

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
        if pe.rules:
            lines.extend(["", "| Result | What the rule asks | Source |", "|---|---|---|"])
            for r in pe.rules:
                hits = f" ({r.count})" if r.count else ""
                own = " (a pqaudit check)" if r.rule.basis == BASELINE else ""
                lines.append(
                    f"| {r.result.replace('_', ' ')}{hits} | {r.rule.asks} | [{r.rule.source}]({r.rule.url}){own} |"
                )
        if pe.violations:
            lines.extend(["", "| Severity | Rule | Asset | Primitive | Message |", "|---|---|---|---|---|"])
            for v in pe.violations:
                lines.append(f"| **DENY** | `{v.rule}` | `{v.location}` | {v.primitive} | {v.message} |")
        if pe.warnings:
            lines.extend(["", "| Severity | Rule | Asset | Primitive | Message |", "|---|---|---|---|---|"])
            for w in pe.warnings:
                lines.append(f"| WARN | `{w.rule}` | `{w.location}` | {w.primitive} | {w.message} |")

    if report.suppressed_findings or view == "auditor":
        lines.extend([
            "",
            f"## Suppressed Findings Audit Trail ({len(report.suppressed_findings)})",
            "",
        ])
        if not report.suppressed_findings:
            lines.append("No inline suppressions recorded.")
        else:
            lines.extend(["| Asset | Primitive | Suppression Reason | Detail |", "|---|---|---|---|"])
            for sup in report.suppressed_findings:
                lines.append(f"| `{sup.location}` | {sup.primitive} | {sup.reason} | {sup.detail} |")

    return "\n".join(lines)
