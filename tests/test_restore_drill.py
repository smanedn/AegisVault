"""Tests for the SHA-256 hash-chained RestoreLedger and safe sandbox restore drill runner."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from aegisvault.models import BackendType, BackupTargetConfig, RestoreConfig
from aegisvault.restore import RestoreLedger, run_restore_drill


class TestRestoreLedgerAndDrill(unittest.TestCase):
    def test_canary_restore_drill_passes_and_updates_hash_chained_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sample_dir = root / "bundle" / "restore_sample"
            sample_dir.mkdir(parents=True)
            canary = sample_dir / "canary.txt"
            payload = b"aegisvault-verified-recovery-payload\n"
            canary.write_bytes(payload)
            expected_sha = hashlib.sha256(payload).hexdigest()

            ledger = RestoreLedger(root / "ledger.json")
            target = BackupTargetConfig(
                id="app-restic",
                name="App Restic",
                backend=BackendType.RESTIC,
                mode="offline",
                bundle_path=str(root / "bundle"),
                restore=RestoreConfig(
                    canary_path="canary.txt",
                    expected_sha256=expected_sha,
                    expected_content="aegisvault-verified-recovery",
                ),
            )

            rec1 = run_restore_drill(target, ledger=ledger, snapshot_id="snap-01")
            self.assertEqual(rec1.status, "passed")
            self.assertEqual(rec1.files_verified, 1)
            self.assertEqual(rec1.bytes_restored, len(payload))
            self.assertTrue(rec1.checksum_verified)
            self.assertEqual(rec1.prev_hash, "GENESIS")
            self.assertTrue(len(rec1.record_hash) == 64)

            rec2 = run_restore_drill(target, ledger=ledger, snapshot_id="snap-02")
            self.assertEqual(rec2.prev_hash, rec1.record_hash)

            valid, errors = ledger.verify_integrity()
            self.assertTrue(valid)
            self.assertEqual(errors, [])

    def test_ledger_detects_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sample_dir = root / "bundle" / "restore_sample"
            sample_dir.mkdir(parents=True)
            (sample_dir / "canary.txt").write_text("ok", encoding="utf-8")

            ledger_path = root / "ledger.json"
            ledger = RestoreLedger(ledger_path)
            target = BackupTargetConfig(
                id="t1",
                name="T1",
                backend=BackendType.RSYNC,
                mode="offline",
                bundle_path=str(root / "bundle"),
            )
            run_restore_drill(target, ledger=ledger)

            # Tamper with stored JSON status
            data = json.loads(ledger_path.read_text(encoding="utf-8"))
            data["records"][0]["notes"] = "tampered note"
            ledger_path.write_text(json.dumps(data), encoding="utf-8")

            valid, errors = ledger.verify_integrity()
            self.assertFalse(valid)
            self.assertTrue(any("hash mismatch" in e for e in errors))

    def test_canary_sha256_mismatch_marks_drill_failed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sample_dir = root / "bundle" / "restore_sample"
            sample_dir.mkdir(parents=True)
            (sample_dir / "canary.txt").write_text("corrupted-content", encoding="utf-8")

            ledger = RestoreLedger(root / "ledger.json")
            target = BackupTargetConfig(
                id="t-bad",
                name="Bad Canary",
                backend=BackendType.RESTIC,
                mode="offline",
                bundle_path=str(root / "bundle"),
                restore=RestoreConfig(
                    canary_path="canary.txt",
                    expected_sha256="0" * 64,
                ),
            )
            rec = run_restore_drill(target, ledger=ledger)
            self.assertEqual(rec.status, "failed")
            self.assertIn("SHA-256 mismatch", rec.notes)

    def test_dry_run_does_not_write_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger = RestoreLedger(Path(tmp) / "ledger.json")
            target = BackupTargetConfig(id="t-dry", name="Dry", backend=BackendType.BORG, mode="offline")
            rec = run_restore_drill(target, ledger=ledger, dry_run=True)
            self.assertEqual(rec.status, "passed")
            self.assertFalse(ledger.exists())


if __name__ == "__main__":
    unittest.main()
