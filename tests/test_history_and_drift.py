"""Tests for persistent JSONL audit history, drift calculation, and regression gating."""

from __future__ import annotations

import io
import json
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path

from aegisvault.cli import main as cli_main
from aegisvault.config import load_config
from aegisvault.engine import run_audit
from aegisvault.history import AuditHistoryStore
from aegisvault.models import Severity

FIXTURES = Path(__file__).parent / "fixtures"
NOW = datetime(2026, 12, 13, 15, 0, 0, tzinfo=timezone.utc)


class TestHistoryAndDrift(unittest.TestCase):
    def test_history_store_append_cap_and_drift_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / "fixtures"
            shutil.copytree(FIXTURES, work)
            existing_ledger = work / "demo-ledger.json"
            if existing_ledger.exists():
                existing_ledger.unlink()
            cfg_path = work / "sample_aegisvault.toml"
            cfg = load_config(cfg_path)
            cfg.history_path = str(work / "history.jsonl")
            cfg.history_max_entries = 2

            # Run 1: baseline recorded
            r1 = run_audit(cfg, target_ids=["app-restic"], now=NOW, record_history=True)
            self.assertIsNone(r1.drift)

            # Simulate improvement by executing restore drill -> AV-RST-001 resolves
            out = io.StringIO()
            with redirect_stdout(out):
                code = cli_main(["verify-restore", "--config", str(cfg_path), "--target", "app-restic"])
            self.assertEqual(code, 0)

            # Run 2: score should improve and AV-RST-001 should be in resolved_findings
            r2 = run_audit(cfg, target_ids=["app-restic"], now=NOW + timedelta(hours=1), record_history=True)
            self.assertIsNotNone(r2.drift)
            assert r2.drift is not None
            self.assertGreater(r2.drift.score_delta, 0)
            self.assertFalse(r2.drift.regressed)
            resolved_ids = {f["rule_id"] for f in r2.drift.resolved_findings}
            self.assertIn("AV-RST-001", resolved_ids)

            # Run 3: make backup stale (age > 170h) -> regression detected + max_entries=2 trims oldest
            r3 = run_audit(cfg, target_ids=["app-restic"], now=NOW + timedelta(days=8), record_history=True)
            self.assertIsNotNone(r3.drift)
            assert r3.drift is not None
            self.assertLess(r3.drift.score_delta, 0)
            self.assertTrue(r3.drift.regressed)
            new_ids = {f["rule_id"] for f in r3.drift.new_findings}
            self.assertIn("AV-AGE-002", new_ids)

            store = AuditHistoryStore(cfg.history_path, max_entries=2)
            self.assertEqual(len(store.load_entries()), 2)

    def test_cli_history_and_fail_on_regression(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / "fixtures"
            shutil.copytree(FIXTURES, work)
            existing_ledger = work / "demo-ledger.json"
            if existing_ledger.exists():
                existing_ledger.unlink()
            cfg_path = work / "sample_aegisvault.toml"

            # Record baseline with app-restic + restore drill passed first
            cli_main(["verify-restore", "--config", str(cfg_path), "--target", "app-restic"])
            out = io.StringIO()
            err = io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code1 = cli_main([
                    "audit", "--config", str(cfg_path), "--target", "app-restic",
                    "--record-history", "--fail-on", "none",
                ])
            self.assertEqual(code1, 0)

            # Check `aegisvault history`
            out_h = io.StringIO()
            with redirect_stdout(out_h):
                code_h = cli_main(["history", "--config", str(cfg_path), "--format", "json"])
            self.assertEqual(code_h, 0)
            hist_payload = json.loads(out_h.getvalue())
            self.assertEqual(hist_payload["entry_count"], 1)

            # Corrupt snapshot timestamp in bundle to trigger AV-AGE-001 regression
            snap_file = work / "restic_healthy" / "snapshots.json"
            snap_file.write_text("[]", encoding="utf-8")

            out2 = io.StringIO()
            with redirect_stdout(out2), redirect_stderr(err):
                code2 = cli_main([
                    "audit", "--config", str(cfg_path), "--target", "app-restic",
                    "--fail-on", "none", "--fail-on-regression",
                ])
            self.assertEqual(code2, 2)


if __name__ == "__main__":
    unittest.main()
