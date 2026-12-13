"""Central audit orchestrator tying collectors, ledger, rules, and scoring together."""

from __future__ import annotations

from datetime import datetime
from typing import Iterable

from . import __version__
from .collectors import collect_target
from .correlation import correlate_with_aegisinfra
from .history import AuditHistoryStore, compute_drift
from .models import (
    AuditConfig,
    AuditReport,
    BackupEvidence,
    Finding,
    TargetAuditResult,
    isoformat_utc,
    utc_now,
)
from .restore import RestoreLedger
from .rules import RuleContext, evaluate_evidence
from .scoring import (
    compute_overall_score,
    compute_target_score,
    count_categories,
    count_severities,
    score_to_grade,
)


def _summarize_evidence(evidence: BackupEvidence, now: datetime) -> dict[str, object]:
    age_hours = (
        round(max(0.0, (now - evidence.latest_snapshot_at).total_seconds() / 3600.0), 2)
        if evidence.latest_snapshot_at
        else None
    )
    real_drills = sorted(
        [r for r in evidence.restore_records if r.drill_type in ("canary_restore", "full_restore_drill")],
        key=lambda r: r.timestamp,
    )
    latest_drill = real_drills[-1] if real_drills else None

    return {
        "snapshot_count": len(evidence.snapshots),
        "latest_snapshot_id": evidence.latest_snapshot_id or None,
        "latest_snapshot_at": isoformat_utc(evidence.latest_snapshot_at),
        "latest_snapshot_age_hours": age_hours,
        "last_job_status": evidence.last_job_status,
        "encryption_status": evidence.encryption_status.value,
        "encryption_mode": evidence.encryption_mode or None,
        "transport_protocol": evidence.transport_protocol or None,
        "transport_encrypted": evidence.transport_encrypted,
        "same_host": evidence.same_host,
        "same_disk": evidence.same_disk,
        "offsite_present": evidence.offsite_present,
        "retention_configured": evidence.retention.configured,
        "destructive_mirror": evidence.retention.destructive_mirror,
        "retention_mechanism": evidence.retention.mechanism or None,
        "last_integrity_check_at": isoformat_utc(evidence.last_integrity_check_at),
        "last_integrity_check_status": evidence.last_integrity_check_status,
        "last_restore_drill_at": isoformat_utc(latest_drill.timestamp) if latest_drill else None,
        "last_restore_drill_status": latest_drill.status if latest_drill else "never_tested",
        "last_restore_rto_seconds": latest_drill.rto_seconds if latest_drill else None,
        "collection_errors": list(evidence.collection_errors),
    }


def run_audit(
    config: AuditConfig,
    *,
    target_ids: Iterable[str] | None = None,
    now: datetime | None = None,
    aegisinfra_reports: Iterable[str] | None = None,
    compare_history: bool = True,
    record_history: bool | None = None,
) -> AuditReport:
    """Execute a full backup resilience audit across configured targets."""
    audit_now = now or utc_now()
    ledger = RestoreLedger(config.ledger_path)
    ledger_valid, ledger_errors = ledger.verify_integrity()
    ledger_records = ledger.load() if ledger_valid else []

    selected_ids = set(target_ids) if target_ids else None
    targets = [
        t for t in config.targets if selected_ids is None or t.id in selected_ids
    ]
    if selected_ids is not None:
        missing = selected_ids - {t.id for t in targets}
        if missing:
            raise ValueError(f"Unknown target id(s): {', '.join(sorted(missing))}")

    ctx = RuleContext(now=audit_now, ledger_valid=ledger_valid)
    target_results: list[TargetAuditResult] = []
    all_findings: list[Finding] = []

    for target in targets:
        evidence = collect_target(target)
        # Merge ledger records for this target without duplicating record_ids
        existing_ids = {r.record_id for r in evidence.restore_records}
        for rec in ledger_records:
            if rec.target_id == target.id and rec.record_id not in existing_ids:
                evidence.restore_records.append(rec)
                existing_ids.add(rec.record_id)

        findings = evaluate_evidence(evidence, ctx)
        t_score = compute_target_score(findings)
        t_grade = score_to_grade(t_score)
        target_results.append(
            TargetAuditResult(
                target_id=target.id,
                target_name=target.name,
                backend=target.backend.value,
                asset_id=target.asset_id,
                hostname=evidence.source_host or target.hostname,
                environment=target.environment,
                criticality=target.criticality,
                resilience_score=t_score,
                grade=t_grade,
                findings=findings,
                summary=_summarize_evidence(evidence, audit_now),
            )
        )
        all_findings.extend(findings)

    all_findings.sort(key=lambda f: (-f.severity.rank, f.target_id, f.rule_id))
    overall_score = compute_overall_score(target_results)
    overall_grade = score_to_grade(overall_score)

    report = AuditReport(
        schema_version="1.0",
        tool="aegisvault",
        tool_version=__version__,
        domain="resilience",
        generated_at=audit_now,
        resilience_score=overall_score,
        grade=overall_grade,
        targets_audited=len(target_results),
        severity_counts=count_severities(all_findings),
        category_counts=count_categories(all_findings),
        targets=target_results,
        findings=all_findings,
        ledger_valid=ledger_valid,
        ledger_errors=ledger_errors,
    )

    ai_paths = list(config.aegisinfra_reports)
    if aegisinfra_reports:
        for p in aegisinfra_reports:
            if p not in ai_paths:
                ai_paths.append(p)
    if ai_paths:
        report.correlation = correlate_with_aegisinfra(report, targets, ai_paths)

    history_store = AuditHistoryStore(config.history_path, max_entries=config.history_max_entries)
    if compare_history:
        previous = history_store.latest_entry()
        report.drift = compute_drift(report, previous)

    should_record = config.record_history if record_history is None else bool(record_history)
    if should_record:
        history_store.append(report)

    return report
