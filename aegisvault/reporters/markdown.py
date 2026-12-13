"""Markdown report generator for PR comments, runbooks, and compliance logs."""

from __future__ import annotations

from ..models import AuditReport, isoformat_utc


def render_markdown(report: AuditReport) -> str:
    lines: list[str] = []
    lines.append("# AegisVault Backup Resilience Report")
    lines.append("")
    lines.append(f"- **Generated:** `{isoformat_utc(report.generated_at)}`")
    lines.append(f"- **Overall Resilience Score:** **{report.resilience_score}/100** (Grade **{report.grade}**)")
    lines.append(f"- **Targets Audited:** {report.targets_audited}")
    lines.append(
        "- **Findings:** "
        + ", ".join(
            f"{k.upper()}: **{report.severity_counts.get(k, 0)}**"
            for k in ("critical", "high", "medium", "low", "info")
        )
    )
    if report.ledger_valid is False:
        lines.append("- **Restore Ledger Status:** FAILED integrity check")
    lines.append("")

    lines.append("## Target Overview")
    lines.append("")
    lines.append("| Target | Backend | Host / Asset | Score | Age | Encryption | Retention | Restore Drill |")
    lines.append("| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: |")

    for t in report.targets:
        s = t.summary
        age_h = s.get("latest_snapshot_age_hours")
        age_str = "none" if age_h is None else (f"{float(age_h)/24.0:.1f}d" if float(age_h) >= 48 else f"{float(age_h):.1f}h")
        ret_str = (
            "destructive mirror"
            if s.get("destructive_mirror")
            else ("configured" if s.get("retention_configured") else "missing")
        )
        lines.append(
            f"| `{t.target_id}` | `{t.backend}` | `{t.hostname or t.asset_id}` | "
            f"**{t.resilience_score}** ({t.grade}) | {age_str} | "
            f"`{s.get('encryption_status', 'unknown')}` | {ret_str} | "
            f"`{s.get('last_restore_drill_status', 'never_tested')}` |"
        )

    lines.append("")
    lines.append("## Findings")
    lines.append("")
    if not report.findings:
        lines.append("No resilience findings detected.")
        return "\n".join(lines) + "\n"

    for f in report.findings:
        lines.append(f"### [{f.severity.value.upper()}] `{f.rule_id}` — {f.title}")
        lines.append(f"- **Target:** `{f.target_id}` ({f.target_name}, `{f.backend}`)")
        lines.append(f"- **Asset / Host:** `{f.asset_id}` / `{f.hostname}` (`{f.environment}`)")
        lines.append(f"- **Detail:** {f.message}")
        lines.append(f"- **Remediation:** {f.remediation}")
        lines.append("")

    return "\n".join(lines) + "\n"
