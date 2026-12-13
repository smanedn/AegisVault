"""Tests for AegisVault healthcheck diagnostics module and CLI command."""

from __future__ import annotations

import io
import json
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from aegisvault.cli import main as cli_main
from aegisvault.healthcheck import render_healthcheck_json, render_healthcheck_terminal, run_healthcheck

FIXTURES = Path(__file__).parent / "fixtures"


class TestHealthcheck(unittest.TestCase):
    def test_default_repo_healthcheck_is_healthy(self) -> None:
        report = run_healthcheck()
        self.assertEqual(report.overall_status, "healthy")
        names = {c.name: c.status for c in report.checks}
        self.assertEqual(names.get("python_runtime"), "ok")
        self.assertEqual(names.get("stdlib_modules"), "ok")
        self.assertEqual(names.get("brand_assets"), "ok")

        text = render_healthcheck_terminal(report)
        self.assertIn("AegisVault", text)
        self.assertIn("HEALTHY", text)

        parsed = json.loads(render_healthcheck_json(report))
        self.assertEqual(parsed["overall_status"], "healthy")

    def test_healthcheck_detects_tampered_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / "fixtures"
            shutil.copytree(FIXTURES, work)
            cfg_path = work / "sample_aegisvault.toml"
            ledger_path = work / "demo-ledger.json"
            ledger_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "records": [
                            {
                                "record_id": "bad-1",
                                "target_id": "app-restic",
                                "backend": "restic",
                                "timestamp": "2026-12-13T10:00:00Z",
                                "snapshot_id": "s1",
                                "drill_type": "canary_restore",
                                "status": "passed",
                                "prev_hash": "GENESIS",
                                "record_hash": "0" * 64,
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            report = run_healthcheck(config_path=cfg_path)
            self.assertEqual(report.overall_status, "unhealthy")
            statuses = {c.name: c.status for c in report.checks}
            self.assertEqual(statuses.get("restore_ledger"), "fail")

    def test_cli_healthcheck_subcommand(self) -> None:
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli_main(["healthcheck", "--format", "json"])
        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["tool"], "aegisvault")
        self.assertIn(payload["overall_status"], ("healthy", "degraded"))


if __name__ == "__main__":
    unittest.main()
