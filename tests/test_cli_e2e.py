"""End-to-end CLI tests verifying subcommands, exit codes, and restore-drill workflow."""

from __future__ import annotations

import io
import json
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from aegisvault.cli import main

FIXTURES = Path(__file__).parent / "fixtures"


class TestCLIEndToEnd(unittest.TestCase):
    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_rules_and_init_config(self) -> None:
        code, stdout, _ = self._run_cli(["rules", "--format", "json"])
        self.assertEqual(code, 0)
        rules = json.loads(stdout)
        rule_ids = {r["rule_id"] for r in rules}
        self.assertIn("AV-AGE-001", rule_ids)
        self.assertIn("AV-ENC-001", rule_ids)
        self.assertIn("AV-LOC-001", rule_ids)
        self.assertIn("AV-RET-001", rule_ids)
        self.assertIn("AV-RST-001", rule_ids)

        with tempfile.TemporaryDirectory() as tmp:
            cfg_out = Path(tmp) / "aegisvault.toml"
            code2, _, _ = self._run_cli(["init-config", "--output", str(cfg_out)])
            self.assertEqual(code2, 0)
            self.assertTrue(cfg_out.is_file())
            # Second call without --force fails with exit code 1
            code3, _, _ = self._run_cli(["init-config", "--output", str(cfg_out)])
            self.assertEqual(code3, 1)

    def test_audit_then_verify_restore_clears_untested_finding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / "fixtures"
            shutil.copytree(FIXTURES, work)
            existing_ledger = work / "demo-ledger.json"
            if existing_ledger.exists():
                existing_ledger.unlink()
            cfg_path = work / "sample_aegisvault.toml"

            # Before restore drill: app-restic has AV-RST-001 (CRITICAL) -> exit code 2
            code_before, out_before, _ = self._run_cli(
                ["audit", "--config", str(cfg_path), "--target", "app-restic", "--format", "json"]
            )
            self.assertEqual(code_before, 2)
            report_before = json.loads(out_before)
            rule_ids_before = {f["rule_id"] for f in report_before["findings"]}
            self.assertIn("AV-RST-001", rule_ids_before)

            # Run safe restore drill for app-restic -> writes ledger
            code_drill, out_drill, _ = self._run_cli(
                ["verify-restore", "--config", str(cfg_path), "--target", "app-restic", "--format", "json"]
            )
            self.assertEqual(code_drill, 0)
            drill_payload = json.loads(out_drill)
            self.assertEqual(drill_payload["drills"][0]["status"], "passed")

            # Verify ledger integrity
            code_led, out_led, _ = self._run_cli(
                ["ledger", "--config", str(cfg_path), "--verify", "--format", "json"]
            )
            self.assertEqual(code_led, 0)
            self.assertTrue(json.loads(out_led)["valid"])

            # Re-audit app-restic: AV-RST-001 is now resolved!
            code_after, out_after, _ = self._run_cli(
                [
                    "audit",
                    "--config",
                    str(cfg_path),
                    "--target",
                    "app-restic",
                    "--format",
                    "json",
                    "--fail-on",
                    "critical",
                ]
            )
            report_after = json.loads(out_after)
            rule_ids_after = {f["rule_id"] for f in report_after["findings"]}
            self.assertNotIn("AV-RST-001", rule_ids_after)
            self.assertEqual(code_after, 0)

    def test_manual_ledger_attestation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / "fixtures"
            shutil.copytree(FIXTURES, work)
            existing_ledger = work / "demo-ledger.json"
            if existing_ledger.exists():
                existing_ledger.unlink()
            cfg_path = work / "sample_aegisvault.toml"

            code, out, _ = self._run_cli(
                [
                    "ledger",
                    "--config",
                    str(cfg_path),
                    "--record-manual",
                    "--target",
                    "pve-pbs",
                    "--snapshot",
                    "vm/101/latest",
                    "--status",
                    "passed",
                    "--rto-seconds",
                    "182.5",
                    "--notes",
                    "Quarterly VM restore drill verified boot and DB service",
                    "--format",
                    "json",
                ]
            )
            self.assertEqual(code, 0)
            rec = json.loads(out)
            self.assertEqual(rec["target_id"], "pve-pbs")
            self.assertEqual(rec["rto_seconds"], 182.5)


if __name__ == "__main__":
    unittest.main()
