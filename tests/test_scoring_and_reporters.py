"""Tests for resilience scoring and Terminal, JSON, Markdown, and SARIF 2.1.0 reporters."""

from __future__ import annotations

import json
import unittest
from datetime import datetime, timezone
from pathlib import Path

from aegisvault.config import load_config
from aegisvault.engine import run_audit
from aegisvault.reporters import render_html, render_json, render_markdown, render_sarif, render_terminal
from aegisvault.scoring import score_to_grade

FIXTURES = Path(__file__).parent / "fixtures"
NOW = datetime(2026, 12, 13, 15, 0, 0, tzinfo=timezone.utc)


class TestScoringAndReporters(unittest.TestCase):
    def test_grade_boundaries(self) -> None:
        self.assertEqual(score_to_grade(95), "A")
        self.assertEqual(score_to_grade(85), "B")
        self.assertEqual(score_to_grade(70), "C")
        self.assertEqual(score_to_grade(55), "D")
        self.assertEqual(score_to_grade(30), "F")

    def test_all_reporters_on_demo_config(self) -> None:
        cfg = load_config(FIXTURES / "sample_aegisvault.toml")
        report = run_audit(cfg, now=NOW)

        self.assertEqual(report.targets_audited, 4)
        self.assertEqual(report.domain, "resilience")
        self.assertGreater(len(report.findings), 0)

        # Terminal
        term = render_terminal(report, use_color=False)
        self.assertIn("AegisVault", term)
        self.assertIn("app-restic", term)
        self.assertIn("db-borg", term)
        self.assertIn("pve-pbs", term)
        self.assertIn("shares-rsync", term)

        # JSON
        parsed_json = json.loads(render_json(report))
        self.assertEqual(parsed_json["schema_version"], "1.0")
        self.assertEqual(parsed_json["tool"], "aegisvault")
        self.assertEqual(parsed_json["domain"], "resilience")
        self.assertEqual(len(parsed_json["targets"]), 4)

        # Markdown
        md = render_markdown(report)
        self.assertIn("# AegisVault Backup Resilience Report", md)
        self.assertIn("| Target | Backend |", md)

        # SARIF 2.1.0
        sarif = json.loads(render_sarif(report))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["name"], "AegisVault")
        self.assertGreater(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 10)
        self.assertEqual(len(sarif["runs"][0]["results"]), len(report.findings))

        # Standalone Offline HTML
        html_doc = render_html(report)
        self.assertIn("<!DOCTYPE html>", html_doc)
        self.assertIn("Aegis<span>Vault</span>", html_doc)
        self.assertIn("app-restic", html_doc)
        self.assertIn("db-borg", html_doc)
        self.assertNotIn("https://cdn.", html_doc)
        self.assertNotIn("<script src=", html_doc)

    def test_html_reporter_escapes_untrusted_input(self) -> None:
        cfg = load_config(FIXTURES / "sample_aegisvault.toml")
        report = run_audit(cfg, now=NOW)
        report.findings[0].message = '<script>alert("xss")</script>'
        html_doc = render_html(report)
        self.assertNotIn('<script>alert("xss")</script>', html_doc)
        self.assertIn("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;", html_doc)


if __name__ == "__main__":
    unittest.main()
