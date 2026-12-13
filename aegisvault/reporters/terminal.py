"""Terminal ANSI reporter (pure stdlib, ASCII-safe for Windows and Linux)."""

from __future__ import annotations

from ..models import AuditReport, Severity, isoformat_utc

_ANSI = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "red": "\033[31m",
    "green": "\033[32m",
    "yellow": "\033[33m",
    "cyan": "\033[36m",
    "magenta": "\033[35m",
}


def _color(text: str, code: str, use_color: bool) -> str:
    if not use_color:
        return text
    return f"{_ANSI.get(code, '')}{text}{_ANSI['reset']}"


def _severity_badge(sev: Severity, use_color: bool) -> str:
    label = f"[{sev.value.upper():8s}]"
    color_map = {
        Severity.CRITICAL: "red",
        Severity.HIGH: "magenta",
        Severity.MEDIUM: "yellow",
        Severity.LOW: "cyan",
        Severity.INFO: "dim",
    }
    return _color(label, color_map[sev], use_color)


def _grade_color(grade: str) -> str:
    if grade in ("A", "B"):
        return "green"
    if grade == "C":
        return "yellow"
    return "red"


def render_terminal(report: AuditReport, *, use_color: bool = True) -> str:
    lines: list[str] = []
    header = f"AegisVault v{report.tool_version} - Backup Resilience Audit"
    lines.append(_color(header, "bold", use_color))
    lines.append("=" * len(header))
    lines.append(f"Generated : {isoformat_utc(report.generated_at)}")
    score_text = f"{report.resilience_score}/100 (Grade {report.grade})"
    lines.append(
        f"Score     : {_color(score_text, _grade_color(report.grade), use_color)} "
        f"| Targets: {report.targets_audited}"
    )

    sev_summary = "  ".join(
        f"{k.upper()}={report.severity_counts.get(k, 0)}"
        for k in ("critical", "high", "medium", "low", "info")
    )
    lines.append(f"Findings  : {sev_summary}")

    if report.drift is not None:
        d = report.drift
        sign = "+" if d.score_delta >= 0 else ""
        drift_txt = (
            f"{sign}{d.score_delta} pts vs {d.previous_run_at} "
            f"(+{len(d.new_findings)} new, -{len(d.resolved_findings)} resolved, "
            f"{len(d.worsened_findings)} escalated)"
        )
        drift_col = "red" if d.regressed else ("green" if d.score_delta > 0 else "cyan")
        lines.append(f"Drift     : {_color(drift_txt, drift_col, use_color)}")

    if report.ledger_valid is False:
        lines.append(
            _color("WARNING   : Restore ledger integrity check FAILED!", "red", use_color)
        )
        for err in report.ledger_errors:
            lines.append(f"            - {err}")

    lines.append("")
    lines.append(_color("Target Summary", "bold", use_color))
    lines.append("-" * 96)
    lines.append(
        f"{'TARGET':22s} {'BACKEND':7s} {'SCORE':9s} {'AGE':10s} {'ENCRYPT':12s} {'RETENTION':11s} {'RESTORE':12s}"
    )
    lines.append("-" * 96)

    for target in report.targets:
        s = target.summary
        age_h = s.get("latest_snapshot_age_hours")
        if age_h is None:
            age_str = "none"
        elif float(age_h) >= 48:
            age_str = f"{float(age_h) / 24.0:.1f}d"
        else:
            age_str = f"{float(age_h):.1f}h"

        enc_str = str(s.get("encryption_status", "unknown"))[:12]
        if s.get("destructive_mirror"):
            ret_str = "MIRROR-DEL"
        elif s.get("retention_configured"):
            ret_str = "ok"
        else:
            ret_str = "none"

        rst_str = str(s.get("last_restore_drill_status", "never_tested"))[:12]
        score_cell = f"{target.resilience_score:3d} ({target.grade})"
        lines.append(
            f"{target.target_id[:22]:22s} {target.backend[:7]:7s} "
            f"{_color(f'{score_cell:9s}', _grade_color(target.grade), use_color)} "
            f"{age_str[:10]:10s} {enc_str:12s} {ret_str:11s} {rst_str:12s}"
        )

    lines.append("-" * 96)

    if not report.findings:
        lines.append("")
        lines.append(_color("No resilience findings detected. All audited backup targets passed.", "green", use_color))
    else:
        lines.append("")
        lines.append(_color(f"Findings ({len(report.findings)})", "bold", use_color))
        lines.append("-" * 96)
        for finding in report.findings:
            badge = _severity_badge(finding.severity, use_color)
            lines.append(
                f"{badge} {finding.rule_id} | {finding.target_id} ({finding.backend}) | {finding.title}"
            )
            lines.append(f"           Detail     : {finding.message}")
            lines.append(f"           Remediation: {finding.remediation}")

    if report.correlation is not None:
        corr = report.correlation
        lines.append("")
        lines.append(
            _color(
                f"Compound Risks (AegisInfra x AegisVault) [{len(corr.compound_risks)}]",
                "bold",
                use_color,
            )
        )
        lines.append("-" * 96)
        lines.append(
            f"Sources: {', '.join(corr.aegisinfra_sources)} | Matched Targets: {corr.matched_targets}"
        )
        if corr.compound_risks:
            for cr in corr.compound_risks:
                badge = _severity_badge(cr.risk_level, use_color)
                lines.append(
                    f"{badge} {cr.risk_id} | {cr.target_id} ({cr.hostname}) | {cr.title}"
                )
                lines.append(f"           Summary    : {cr.summary}")
                lines.append(f"           Remediation: {cr.remediation}")
        else:
            lines.append(_color("No compound exposure x resilience risks detected.", "green", use_color))

        if corr.unmatched_exposure_hosts:
            lines.append("")
            lines.append(
                _color(
                    "Exposed AegisInfra hosts without backup coverage: "
                    + ", ".join(corr.unmatched_exposure_hosts),
                    "yellow",
                    use_color,
                )
            )

    return "\n".join(lines) + "\n"
