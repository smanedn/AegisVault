"""Unit tests covering every AegisVault AV-* resilience rule."""

from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone

from aegisvault.models import (
    BackendType,
    BackupEvidence,
    BackupTargetConfig,
    EncryptionStatus,
    RestoreDrillRecord,
    RetentionPolicy,
    Severity,
)
from aegisvault.rules import RuleContext, evaluate_evidence

NOW = datetime(2026, 12, 13, 15, 0, 0, tzinfo=timezone.utc)


def _healthy_evidence() -> BackupEvidence:
    target = BackupTargetConfig(
        id="healthy-1",
        name="Healthy Target",
        backend=BackendType.RESTIC,
        source_host="app-01.internal",
        target_host="s3.example.com",
        repository="s3:s3.example.com/backups",
        offsite_copy=True,
    )
    return BackupEvidence(
        target=target,
        latest_snapshot_at=NOW - timedelta(hours=4),
        latest_snapshot_id="snap-ok",
        last_job_status="ok",
        encryption_status=EncryptionStatus.ENCRYPTED,
        encryption_mode="restic-native",
        transport_encrypted=True,
        transport_protocol="s3",
        source_host="app-01.internal",
        target_host="s3.example.com",
        same_host=False,
        same_disk=False,
        offsite_present=True,
        retention=RetentionPolicy(
            configured=True,
            keep_daily=7,
            keep_weekly=4,
            keep_monthly=6,
            mechanism="restic forget --prune",
        ),
        restore_records=[
            RestoreDrillRecord(
                record_id="drill-1",
                target_id="healthy-1",
                backend="restic",
                timestamp=NOW - timedelta(days=10),
                snapshot_id="snap-ok",
                drill_type="canary_restore",
                status="passed",
                files_verified=1,
                bytes_restored=64,
                rto_seconds=1.2,
                checksum_verified=True,
            )
        ],
    )


class TestResilienceRules(unittest.TestCase):
    def setUp(self) -> None:
        self.ctx = RuleContext(now=NOW)

    def test_healthy_target_produces_zero_findings(self) -> None:
        ev = _healthy_evidence()
        self.assertEqual(evaluate_evidence(ev, self.ctx), [])

    def test_freshness_rules(self) -> None:
        # AV-AGE-001: No backups
        ev = _healthy_evidence()
        ev.latest_snapshot_at = None
        ids = {f.rule_id: f.severity for f in evaluate_evidence(ev, self.ctx)}
        self.assertEqual(ids.get("AV-AGE-001"), Severity.CRITICAL)

        # AV-AGE-002: WARN (30h), HIGH (80h), CRITICAL (200h)
        for hours, expected_sev in ((30, Severity.MEDIUM), (80, Severity.HIGH), (200, Severity.CRITICAL)):
            ev2 = _healthy_evidence()
            ev2.latest_snapshot_at = NOW - timedelta(hours=hours)
            findings = evaluate_evidence(ev2, self.ctx)
            age_f = next(f for f in findings if f.rule_id == "AV-AGE-002")
            self.assertEqual(age_f.severity, expected_sev)

        # AV-AGE-003: Last job failed
        ev3 = _healthy_evidence()
        ev3.last_job_status = "failed"
        ev3.last_job_error = "disk full"
        ids3 = {f.rule_id for f in evaluate_evidence(ev3, self.ctx)}
        self.assertIn("AV-AGE-003", ids3)

    def test_encryption_rules(self) -> None:
        ev = _healthy_evidence()
        ev.encryption_status = EncryptionStatus.UNENCRYPTED
        ev.transport_encrypted = False
        ev.transport_protocol = "rsync-daemon"
        ev.credential_issues = ["Hardcoded secret environment variable (RESTIC_PASSWORD) found in cron"]
        findings = {f.rule_id: f.severity for f in evaluate_evidence(ev, self.ctx)}
        self.assertEqual(findings.get("AV-ENC-001"), Severity.CRITICAL)
        self.assertEqual(findings.get("AV-ENC-002"), Severity.HIGH)
        self.assertEqual(findings.get("AV-ENC-003"), Severity.HIGH)

    def test_colocation_rules(self) -> None:
        # Same disk -> AV-LOC-001 CRITICAL
        ev1 = _healthy_evidence()
        ev1.same_host = True
        ev1.same_disk = True
        ev1.offsite_present = False
        ids1 = {f.rule_id: f.severity for f in evaluate_evidence(ev1, self.ctx)}
        self.assertEqual(ids1.get("AV-LOC-001"), Severity.CRITICAL)
        self.assertNotIn("AV-LOC-002", ids1)

        # Same host, different disk -> AV-LOC-002 HIGH + AV-LOC-003 MEDIUM
        ev2 = _healthy_evidence()
        ev2.same_host = True
        ev2.same_disk = False
        ev2.offsite_present = False
        ids2 = {f.rule_id: f.severity for f in evaluate_evidence(ev2, self.ctx)}
        self.assertEqual(ids2.get("AV-LOC-002"), Severity.HIGH)
        self.assertEqual(ids2.get("AV-LOC-003"), Severity.MEDIUM)

    def test_retention_rules(self) -> None:
        # AV-RET-001 destructive mirror
        ev1 = _healthy_evidence()
        ev1.retention = RetentionPolicy(configured=False, destructive_mirror=True, mechanism="rsync --delete")
        self.assertEqual(
            {f.rule_id: f.severity for f in evaluate_evidence(ev1, self.ctx)}.get("AV-RET-001"),
            Severity.CRITICAL,
        )

        # AV-RET-002 missing retention
        ev2 = _healthy_evidence()
        ev2.retention = RetentionPolicy(configured=False)
        self.assertEqual(
            {f.rule_id: f.severity for f in evaluate_evidence(ev2, self.ctx)}.get("AV-RET-002"),
            Severity.HIGH,
        )

        # AV-RET-003 retention too short
        ev3 = _healthy_evidence()
        ev3.retention = RetentionPolicy(configured=True, keep_last=2, mechanism="borg prune")
        self.assertEqual(
            {f.rule_id: f.severity for f in evaluate_evidence(ev3, self.ctx)}.get("AV-RET-003"),
            Severity.MEDIUM,
        )

    def test_restore_rules(self) -> None:
        # AV-RST-001 never tested
        ev1 = _healthy_evidence()
        ev1.restore_records = []
        self.assertEqual(
            {f.rule_id: f.severity for f in evaluate_evidence(ev1, self.ctx)}.get("AV-RST-001"),
            Severity.CRITICAL,
        )

        # AV-RST-003 integrity check only (no restore drill)
        ev2 = _healthy_evidence()
        ev2.restore_records = []
        ev2.last_integrity_check_at = NOW - timedelta(days=2)
        ev2.last_integrity_check_status = "ok"
        ids2 = {f.rule_id: f.severity for f in evaluate_evidence(ev2, self.ctx)}
        self.assertEqual(ids2.get("AV-RST-003"), Severity.HIGH)
        self.assertNotIn("AV-RST-001", ids2)

        # AV-RST-002 stale restore drill (> 90d)
        ev3 = _healthy_evidence()
        ev3.restore_records[0].timestamp = NOW - timedelta(days=120)
        self.assertEqual(
            {f.rule_id: f.severity for f in evaluate_evidence(ev3, self.ctx)}.get("AV-RST-002"),
            Severity.HIGH,
        )

        # AV-RST-004 failed restore drill
        ev4 = _healthy_evidence()
        ev4.restore_records[0].status = "failed"
        self.assertEqual(
            {f.rule_id: f.severity for f in evaluate_evidence(ev4, self.ctx)}.get("AV-RST-004"),
            Severity.CRITICAL,
        )


if __name__ == "__main__":
    unittest.main()
