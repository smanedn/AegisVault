"""Restore testing and verification rules (AV-RST-*)."""

from __future__ import annotations

from ..models import BackupEvidence, Finding, RuleCategory, Severity, isoformat_utc
from .base import BaseRule, RuleContext, RuleDescriptor

REAL_RESTORE_TYPES = {"full_restore_drill", "canary_restore"}


class RestoreVerificationRule(BaseRule):
    descriptors = (
        RuleDescriptor(
            rule_id="AV-RST-001",
            title="Backup restore has never been tested",
            category=RuleCategory.RESTORE,
            default_severity=Severity.CRITICAL,
            description="No evidence of an actual restore drill or repository verification exists for this target.",
        ),
        RuleDescriptor(
            rule_id="AV-RST-002",
            title="Last verified restore drill is too old",
            category=RuleCategory.RESTORE,
            default_severity=Severity.HIGH,
            description="The last successful restore test exceeds the maximum allowed restore-drill interval.",
        ),
        RuleDescriptor(
            rule_id="AV-RST-003",
            title="Only integrity check performed — end-to-end restore never tested",
            category=RuleCategory.RESTORE,
            default_severity=Severity.HIGH,
            description="Chunk/archive integrity verification exists (e.g. restic check / PBS verify), but an actual file restore has never been tested.",
        ),
        RuleDescriptor(
            rule_id="AV-RST-004",
            title="Latest restore drill or integrity verification failed",
            category=RuleCategory.RESTORE,
            default_severity=Severity.CRITICAL,
            description="The most recent restore drill or integrity check failed, indicating potential data corruption or unusable decryption keys.",
        ),
    )

    def evaluate(self, evidence: BackupEvidence, ctx: RuleContext) -> list[Finding]:
        findings: list[Finding] = []
        thresholds = evidence.target.thresholds

        real_drills = sorted(
            [r for r in evidence.restore_records if r.drill_type in REAL_RESTORE_TYPES],
            key=lambda r: r.timestamp,
        )
        integrity_failed = evidence.last_integrity_check_status == "failed"

        if integrity_failed:
            findings.append(
                self.make_finding(
                    evidence,
                    rule_id="AV-RST-004",
                    title="Latest restore drill or integrity verification failed",
                    category=RuleCategory.RESTORE,
                    severity=Severity.CRITICAL,
                    message=(
                        f"Repository integrity verification failed for '{evidence.target.name}'."
                    ),
                    remediation=(
                        "Investigate corrupted chunks/media immediately, repair or recreate the backup "
                        "repository, and execute a verified restore drill."
                    ),
                    details={
                        "last_integrity_check_at": isoformat_utc(evidence.last_integrity_check_at),
                        "last_integrity_check_status": evidence.last_integrity_check_status,
                    },
                )
            )

        if real_drills:
            latest = real_drills[-1]
            if latest.status != "passed":
                if not integrity_failed:
                    findings.append(
                        self.make_finding(
                            evidence,
                            rule_id="AV-RST-004",
                            title="Latest restore drill or integrity verification failed",
                            category=RuleCategory.RESTORE,
                            severity=Severity.CRITICAL,
                            message=(
                                f"Most recent restore drill '{latest.record_id}' on snapshot "
                                f"'{latest.snapshot_id}' FAILED ({latest.notes or 'verification error'})."
                            ),
                            remediation=(
                                "Diagnose decryption key, permissions, or archive corruption issues and "
                                "re-run 'aegisvault verify-restore' until it passes."
                            ),
                            details=latest.to_dict(),
                        )
                    )
                return findings

            age_days = max(0.0, (ctx.now - latest.timestamp).total_seconds() / 86400.0)
            if age_days > thresholds.restore_max_age_days:
                findings.append(
                    self.make_finding(
                        evidence,
                        rule_id="AV-RST-002",
                        title="Last verified restore drill is too old",
                        category=RuleCategory.RESTORE,
                        severity=Severity.HIGH,
                        message=(
                            f"Last passed restore drill was {age_days:.1f} days ago "
                            f"(limit: {thresholds.restore_max_age_days} days)."
                        ),
                        remediation=(
                            f"Run 'aegisvault verify-restore --target {evidence.target.id}' to execute "
                            "a fresh non-destructive sandbox restore drill and update the restore ledger."
                        ),
                        details={
                            "last_drill_id": latest.record_id,
                            "last_drill_at": isoformat_utc(latest.timestamp),
                            "age_days": round(age_days, 1),
                            "max_age_days": thresholds.restore_max_age_days,
                            "last_rto_seconds": latest.rto_seconds,
                        },
                    )
                )
            return findings

        # No real restore drills found — check if at least a recent passing integrity check exists
        has_passing_integrity = False
        integrity_age_days: float | None = None
        if evidence.last_integrity_check_at is not None and evidence.last_integrity_check_status == "ok":
            integrity_age_days = max(
                0.0, (ctx.now - evidence.last_integrity_check_at).total_seconds() / 86400.0
            )
            if integrity_age_days <= thresholds.verify_max_age_days:
                has_passing_integrity = True

        if has_passing_integrity:
            findings.append(
                self.make_finding(
                    evidence,
                    rule_id="AV-RST-003",
                    title="Only integrity check performed — end-to-end restore never tested",
                    category=RuleCategory.RESTORE,
                    severity=Severity.HIGH,
                    message=(
                        f"Integrity check passed {integrity_age_days:.1f} days ago, but an end-to-end "
                        f"file restore drill has never been recorded for '{evidence.target.name}'."
                    ),
                    remediation=(
                        f"Run 'aegisvault verify-restore --target {evidence.target.id}' to verify actual "
                        "file decryption, extraction, checksum integrity, and RTO in an isolated sandbox."
                    ),
                    details={
                        "last_integrity_check_at": isoformat_utc(evidence.last_integrity_check_at),
                        "integrity_age_days": round(integrity_age_days or 0.0, 1),
                    },
                )
            )
        elif not integrity_failed:
            findings.append(
                self.make_finding(
                    evidence,
                    rule_id="AV-RST-001",
                    title="Backup restore has never been tested",
                    category=RuleCategory.RESTORE,
                    severity=Severity.CRITICAL,
                    message=(
                        f"No restore drill evidence exists for '{evidence.target.name}'. "
                        "An untested backup cannot be assumed recoverable."
                    ),
                    remediation=(
                        f"Execute a safe sandbox restore test using 'aegisvault verify-restore --target {evidence.target.id}' "
                        "and schedule recurring restore drills at least every "
                        f"{thresholds.restore_max_age_days} days."
                    ),
                    details={
                        "restore_records_count": 0,
                        "last_integrity_check_at": isoformat_utc(evidence.last_integrity_check_at),
                    },
                )
            )

        return findings
