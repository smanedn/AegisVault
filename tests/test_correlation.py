"""Tests for AegisInfra exposure x resilience correlation and compound risks."""

from __future__ import annotations

import json
import unittest
from datetime import datetime, timezone
from pathlib import Path

from aegisvault.config import load_config
from aegisvault.engine import run_audit
from aegisvault.models import Severity
from aegisvault.reporters import render_html, render_json, render_markdown, render_sarif, render_terminal

FIXTURES = Path(__file__).parent / "fixtures"
NOW = datetime(2026, 12, 13, 15, 0, 0, tzinfo=timezone.utc)


class TestAegisInfraCorrelation(unittest.TestCase):
    def test_correlates_hosts_and_ip_aliases_and_surfaces_unmatched(self) -> None:
        cfg = load_config(FIXTURES / "sample_aegisvault.toml")
        cfg.ledger_path = str(FIXTURES / "__nonexistent_ledger__.json")
        # Map 10.0.0.50 via host_aliases onto pve-pbs
        pve_target = next(t for t in cfg.targets if t.id == "pve-pbs")
        pve_target.host_aliases.append("10.0.0.50")

        report = run_audit(
            cfg,
            now=NOW,
            aegisinfra_reports=[str(FIXTURES / "aegisinfra_sample.json")],
            compare_history=False,
        )

        self.assertIsNotNone(report.correlation)
        corr = report.correlation
        assert corr is not None
        self.assertEqual(corr.matched_targets, 3)  # app-restic, db-borg, pve-pbs
        self.assertIn("unprotected-web.internal", corr.unmatched_exposure_hosts)

        by_target_rule = {(cr.target_id, cr.risk_id): cr for cr in corr.compound_risks}
        # db-borg has CRITICAL exposure + AV-AGE-001/AV-LOC-001/AV-RST-001 AND AV-ENC-001
        self.assertIn(("db-borg", "AV-CMP-001"), by_target_rule)
        self.assertEqual(by_target_rule[("db-borg", "AV-CMP-001")].risk_level, Severity.CRITICAL)
        self.assertIn(("db-borg", "AV-CMP-002"), by_target_rule)
        # app-restic has HIGH exposure + AV-RST-001
        self.assertIn(("app-restic", "AV-CMP-001"), by_target_rule)
        # pve-pbs matched via IP alias 10.0.0.50 -> has AV-ENC-001 -> AV-CMP-002
        self.assertIn(("pve-pbs", "AV-CMP-002"), by_target_rule)

    def test_correlation_renders_in_all_output_formats(self) -> None:
        cfg = load_config(FIXTURES / "sample_aegisvault.toml")
        cfg.ledger_path = str(FIXTURES / "__nonexistent_ledger__.json")
        report = run_audit(
            cfg,
            now=NOW,
            aegisinfra_reports=[str(FIXTURES / "aegisinfra_sample.json")],
            compare_history=False,
        )

        term = render_terminal(report, use_color=False)
        self.assertIn("Compound Risks (AegisInfra x AegisVault)", term)
        self.assertIn("AV-CMP-001", term)
        self.assertIn("unprotected-web.internal", term)

        md = render_markdown(report)
        self.assertIn("## Compound Risks (AegisInfra", md)
        self.assertIn("AV-CMP-001", md)

        html_doc = render_html(report)
        self.assertIn("Compound Risks (AegisInfra", html_doc)
        self.assertIn("AV-CMP-001", html_doc)

        parsed_json = json.loads(render_json(report))
        self.assertIsNotNone(parsed_json["correlation"])
        self.assertGreater(len(parsed_json["correlation"]["compound_risks"]), 0)

        sarif = json.loads(render_sarif(report))
        sarif_rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
        self.assertIn("AV-CMP-001", sarif_rule_ids)
        driver_rule_ids = {r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
        self.assertIn("AV-CMP-001", driver_rule_ids)
        self.assertIn("AV-CMP-004", driver_rule_ids)


if __name__ == "__main__":
    unittest.main()
