"""Freshness and backup job health rules (AV-AGE-*)."""

from __future__ import annotations

from ..models import BackupEvidence, Finding, RuleCategory, Severity, isoformat_utc
from .base import BaseRule, RuleContext, RuleDescriptor


class FreshnessRule(BaseRule):
    descriptors = (
        RuleDescriptor(
            rule_id="AV-AGE-001",
            title="No backups found in repository",
            category=RuleCategory.FRESHNESS,
            default_severity=Severity.CRITICAL,
            description="The target repository contains zero snapshots or backup records.",
        ),
        RuleDescriptor(
            rule_id="AV-AGE-002",
            title="Backup exceeds configured RPO age threshold",
            category=RuleCategory.FRESHNESS,
            default_severity=Severity.HIGH,
            description="The latest backup snapshot is older than the allowed freshness threshold.",
        ),
        RuleDescriptor(
            rule_id="AV-AGE-003",
            title="Most recent backup job failed",
            category=RuleCategory.FRESHNESS,
            default_severity=Severity.HIGH,
            description="Logs or task history indicate the latest backup run exited with an error.",
        ),
    )

    def evaluate(self, evidence: BackupEvidence, ctx: RuleContext) -> list[Finding]:
        findings: list[Finding] = []
        thresholds = evidence.target.thresholds

        if evidence.latest_snapshot_at is None:
            if not evidence.collection_errors:
                findings.append(
                    self.make_finding(
                        evidence,
                        rule_id="AV-AGE-001",
                        title="No backups found in repository",
                        category=RuleCategory.FRESHNESS,
                        severity=Severity.CRITICAL,
                        message=(
                            f"Target '{evidence.target.name}' ({evidence.target.backend.value}) has no "
                            "recorded snapshots or completed backups."
                        ),
                        remediation=(
                            "Verify backup scheduler timers/cron jobs, run an initial backup immediately, "
                            "and configure alerting on missed backup runs."
                        ),
                        details={"snapshot_count": 0},
                    )
                )
        else:
            age_hours = max(0.0, (ctx.now - evidence.latest_snapshot_at).total_seconds() / 3600.0)
            severity: Severity | None = None
            breached_threshold: float | None = None
            if age_hours >= thresholds.critical_age_hours:
                severity = Severity.CRITICAL
                breached_threshold = thresholds.critical_age_hours
            elif age_hours >= thresholds.high_age_hours:
                severity = Severity.HIGH
                breached_threshold = thresholds.high_age_hours
            elif age_hours >= thresholds.warn_age_hours:
                severity = Severity.MEDIUM
                breached_threshold = thresholds.warn_age_hours

            if severity is not None and breached_threshold is not None:
                age_days = age_hours / 24.0
                findings.append(
                    self.make_finding(
                        evidence,
                        rule_id="AV-AGE-002",
                        title="Backup exceeds configured RPO age threshold",
                        category=RuleCategory.FRESHNESS,
                        severity=severity,
                        message=(
                            f"Latest snapshot '{evidence.latest_snapshot_id}' is {age_hours:.1f}h "
                            f"({age_days:.1f}d) old, exceeding the {breached_threshold:.0f}h threshold."
                        ),
                        remediation=(
                            "Inspect backup scheduler logs, confirm network/storage reachability, "
                            "and restore automated backup cadence within the target RPO."
                        ),
                        details={
                            "latest_snapshot_id": evidence.latest_snapshot_id,
                            "latest_snapshot_at": isoformat_utc(evidence.latest_snapshot_at),
                            "age_hours": round(age_hours, 2),
                            "threshold_hours": breached_threshold,
                        },
                    )
                )

        if evidence.last_job_status == "failed":
            err_suffix = f" ({evidence.last_job_error})" if evidence.last_job_error else ""
            findings.append(
                self.make_finding(
                    evidence,
                    rule_id="AV-AGE-003",
                    title="Most recent backup job failed",
                    category=RuleCategory.FRESHNESS,
                    severity=Severity.HIGH,
                    message=f"The most recent backup execution failed{err_suffix}.",
                    remediation=(
                        "Review job logs, resolve authentication/disk/network failures, and re-run "
                        "the backup job until it completes cleanly."
                    ),
                    details={
                        "last_job_status": evidence.last_job_status,
                        "last_job_error": evidence.last_job_error,
                    },
                )
            )

        return findings
