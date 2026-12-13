"""Retention policy and ransomware-resilient versioning rules (AV-RET-*)."""

from __future__ import annotations

from ..models import BackupEvidence, Finding, RuleCategory, Severity
from .base import BaseRule, RuleContext, RuleDescriptor


class RetentionRule(BaseRule):
    descriptors = (
        RuleDescriptor(
            rule_id="AV-RET-001",
            title="Destructive mirror without point-in-time retention",
            category=RuleCategory.RETENTION,
            default_severity=Severity.CRITICAL,
            description="Backup uses destructive mirroring (e.g. rsync --delete) without snapshots or versioned history; deletions and ransomware propagate immediately.",
        ),
        RuleDescriptor(
            rule_id="AV-RET-002",
            title="No backup retention or pruning policy configured",
            category=RuleCategory.RETENTION,
            default_severity=Severity.HIGH,
            description="No forget/prune/retention schedule was detected for this repository.",
        ),
        RuleDescriptor(
            rule_id="AV-RET-003",
            title="Retention history window is too short",
            category=RuleCategory.RETENTION,
            default_severity=Severity.MEDIUM,
            description="Configured retention keeps too few historical recovery points to survive delayed corruption or ransomware detection.",
        ),
    )

    def evaluate(self, evidence: BackupEvidence, ctx: RuleContext) -> list[Finding]:
        findings: list[Finding] = []
        ret = evidence.retention

        if ret.destructive_mirror:
            findings.append(
                self.make_finding(
                    evidence,
                    rule_id="AV-RET-001",
                    title="Destructive mirror without point-in-time retention",
                    category=RuleCategory.RETENTION,
                    severity=Severity.CRITICAL,
                    message=(
                        f"Target '{evidence.target.name}' runs a destructive mirror ({ret.mechanism}) "
                        "with zero historical snapshots; accidental deletion or ransomware will overwrite the backup."
                    ),
                    remediation=(
                        "Replace plain 'rsync --delete' with versioned snapshots ('--link-dest', rsnapshot, "
                        "ZFS/Btrfs snapshots on target) or migrate to restic/borg with append-only retention."
                    ),
                    details=ret.to_dict(),
                )
            )
            return findings

        if not ret.configured:
            remediation_map = {
                "restic": "Schedule 'restic forget --keep-daily 7 --keep-weekly 4 --keep-monthly 6 --prune'.",
                "borg": "Schedule 'borg prune --keep-daily 7 --keep-weekly 4 --keep-monthly 6' followed by 'borg compact'.",
                "pbs": "Configure a PBS prune job on the datastore (e.g. keep-daily=7, keep-weekly=4, keep-monthly=6).",
                "rsync": "Add snapshot rotation (rsnapshot, --link-dest rotation, or ZFS/Btrfs snapshot retention).",
            }
            findings.append(
                self.make_finding(
                    evidence,
                    rule_id="AV-RET-002",
                    title="No backup retention or pruning policy configured",
                    category=RuleCategory.RETENTION,
                    severity=Severity.HIGH,
                    message=(
                        f"No retention or pruning policy was detected for '{evidence.target.name}' "
                        f"({evidence.target.backend.value})."
                    ),
                    remediation=remediation_map.get(
                        evidence.target.backend.value,
                        "Configure an explicit multi-tier retention policy (daily/weekly/monthly).",
                    ),
                    details=ret.to_dict(),
                )
            )
            return findings

        # Retention is configured — check whether explicit keep counts are dangerously thin
        explicit_counts = [
            v
            for v in (
                ret.keep_last,
                ret.keep_hourly,
                ret.keep_daily,
                ret.keep_weekly,
                ret.keep_monthly,
                ret.keep_yearly,
            )
            if v is not None
        ]
        if explicit_counts and not ret.has_multi_tier_retention():
            findings.append(
                self.make_finding(
                    evidence,
                    rule_id="AV-RET-003",
                    title="Retention history window is too short",
                    category=RuleCategory.RETENTION,
                    severity=Severity.MEDIUM,
                    message=(
                        f"Configured retention ({ret.mechanism}) keeps fewer than 7 daily points "
                        "and has no weekly/monthly/yearly tier."
                    ),
                    remediation=(
                        "Expand retention to at least 7 daily, 4 weekly, and 3-6 monthly recovery points "
                        "to protect against latent data corruption or stealthy ransomware."
                    ),
                    details=ret.to_dict(),
                )
            )

        return findings
