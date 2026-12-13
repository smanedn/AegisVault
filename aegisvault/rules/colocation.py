"""Host/disk co-location and 3-2-1 isolation rules (AV-LOC-*)."""

from __future__ import annotations

from ..models import BackupEvidence, Finding, RuleCategory, Severity
from .base import BaseRule, RuleContext, RuleDescriptor


class ColocationRule(BaseRule):
    descriptors = (
        RuleDescriptor(
            rule_id="AV-LOC-001",
            title="Backup stored on the same disk or pool as source data",
            category=RuleCategory.COLOCATION,
            default_severity=Severity.CRITICAL,
            description="Source data and backup repository share the same underlying physical disk, partition, or storage pool.",
        ),
        RuleDescriptor(
            rule_id="AV-LOC-002",
            title="Backup stored on the same host as source data",
            category=RuleCategory.COLOCATION,
            default_severity=Severity.HIGH,
            description="Backup resides on the same host as the protected data, creating a single point of failure for host compromise or hardware loss.",
        ),
        RuleDescriptor(
            rule_id="AV-LOC-003",
            title="No off-site copy or replication configured (3-2-1 gap)",
            category=RuleCategory.COLOCATION,
            default_severity=Severity.MEDIUM,
            description="Backups are not replicated to an off-site or independent remote destination.",
        ),
    )

    def evaluate(self, evidence: BackupEvidence, ctx: RuleContext) -> list[Finding]:
        findings: list[Finding] = []

        if evidence.same_disk is True:
            findings.append(
                self.make_finding(
                    evidence,
                    rule_id="AV-LOC-001",
                    title="Backup stored on the same disk or pool as source data",
                    category=RuleCategory.COLOCATION,
                    severity=Severity.CRITICAL,
                    message=(
                        f"Backup for '{evidence.source_host or evidence.target.hostname}' is stored on the "
                        f"same host and underlying disk/pool ({evidence.source_device or evidence.source_mount or 'local disk'}) "
                        "as the source data."
                    ),
                    remediation=(
                        "Move the backup repository to a separate host and independent storage device, "
                        "and add an off-site immutable copy (3-2-1 rule)."
                    ),
                    details={
                        "source_host": evidence.source_host,
                        "target_host": evidence.target_host,
                        "source_device": evidence.source_device,
                        "target_device": evidence.target_device,
                        "source_mount": evidence.source_mount,
                        "target_mount": evidence.target_mount,
                    },
                )
            )
        elif evidence.same_host is True:
            findings.append(
                self.make_finding(
                    evidence,
                    rule_id="AV-LOC-002",
                    title="Backup stored on the same host as source data",
                    category=RuleCategory.COLOCATION,
                    severity=Severity.HIGH,
                    message=(
                        f"Backup repository '{evidence.target.repository}' resides on the same host "
                        f"('{evidence.source_host or 'localhost'}') as the source data."
                    ),
                    remediation=(
                        "Replicate backups to a dedicated backup server, NAS, or cloud object storage "
                        "with separate credentials so a host compromise or power surge cannot destroy backups."
                    ),
                    details={
                        "source_host": evidence.source_host,
                        "target_host": evidence.target_host,
                        "repository": evidence.target.repository,
                    },
                )
            )

        if evidence.offsite_present is False and evidence.same_disk is not True:
            findings.append(
                self.make_finding(
                    evidence,
                    rule_id="AV-LOC-003",
                    title="No off-site copy or replication configured (3-2-1 gap)",
                    category=RuleCategory.COLOCATION,
                    severity=Severity.MEDIUM,
                    message=(
                        f"Target '{evidence.target.name}' has no detected off-site backup copy or remote sync job."
                    ),
                    remediation=(
                        "Configure an off-site copy (e.g., PBS remote sync job, restic/borg replication to S3/B2 "
                        "with Object Lock, or remote SSH repository) to satisfy the 3-2-1 backup strategy."
                    ),
                    details={
                        "offsite_present": False,
                        "target_host": evidence.target_host,
                    },
                )
            )

        return findings
