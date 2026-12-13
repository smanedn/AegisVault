"""Tests for TOML config round-trip serialization, launcher routing, and Configuration UI."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import run as launcher
from aegisvault.config import dump_config_toml, load_config, save_config
from aegisvault.models import Severity

FIXTURES = Path(__file__).parent / "fixtures"


class TestConfigSerialization(unittest.TestCase):
    def test_save_and_reload_round_trip(self) -> None:
        original = load_config(FIXTURES / "sample_aegisvault.toml")
        original.default_fail_on = Severity.CRITICAL
        original.thresholds.warn_age_hours = 12.0
        original.thresholds.restore_max_age_days = 60
        # Give target 0 a custom threshold override
        original.targets[0].thresholds.critical_age_hours = 96.0
        original.targets[0].options["password_env"] = "RESTIC_PASSWORD"

        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "roundtrip.toml"
            save_config(original, out_path)
            reloaded = load_config(out_path)

        self.assertEqual(reloaded.default_fail_on, Severity.CRITICAL)
        self.assertEqual(reloaded.thresholds.warn_age_hours, 12.0)
        self.assertEqual(reloaded.thresholds.restore_max_age_days, 60)
        self.assertEqual(len(reloaded.targets), len(original.targets))
        self.assertEqual(reloaded.targets[0].id, original.targets[0].id)
        self.assertEqual(reloaded.targets[0].thresholds.critical_age_hours, 96.0)
        self.assertEqual(reloaded.targets[0].options.get("password_env"), "RESTIC_PASSWORD")
        self.assertEqual(reloaded.targets[0].restore.canary_path, original.targets[0].restore.canary_path)
        self.assertEqual(reloaded.targets[0].restore.expected_content, original.targets[0].restore.expected_content)
        self.assertEqual(reloaded.targets[2].options.get("pbs_datastore"), "prod-datastore")

    def test_dump_config_toml_contains_expected_sections(self) -> None:
        cfg = load_config(FIXTURES / "sample_aegisvault.toml")
        text = dump_config_toml(cfg)
        self.assertIn("[audit]", text)
        self.assertIn("[thresholds]", text)
        self.assertIn("[[targets]]", text)
        self.assertIn("[targets.restore]", text)


class TestLauncherRouting(unittest.TestCase):
    def test_no_args_opens_ui(self) -> None:
        args = launcher.build_cli_args([], quiet=True)
        self.assertEqual(args[0], "ui")
        self.assertEqual(args[1], "--config")

    def test_flags_only_routes_to_audit(self) -> None:
        args = launcher.build_cli_args(["--format", "json"], quiet=True)
        self.assertEqual(args[0], "audit")
        self.assertIn("--config", args)
        self.assertIn("--format", args)

    def test_explicit_subcommands_preserved(self) -> None:
        args = launcher.build_cli_args(["rules", "--format", "json"], quiet=True)
        self.assertEqual(args, ["rules", "--format", "json"])

        args2 = launcher.build_cli_args(["audit", "--config", "custom.toml"], quiet=True)
        self.assertEqual(args2, ["audit", "--config", "custom.toml"])


class TestConfigurationUI(unittest.TestCase):
    def test_tkinter_app_builds_edits_and_audits(self) -> None:
        try:
            import tkinter as tk
            from tkinter import filedialog, messagebox, ttk
        except Exception as exc:
            self.skipTest(f"tkinter unavailable: {exc}")

        try:
            root = tk.Tk()
        except tk.TclError as exc:
            self.skipTest(f"No display available for tkinter test: {exc}")

        root.withdraw()
        try:
            from aegisvault.ui import AegisVaultApp

            app = AegisVaultApp(
                root,
                initial_config=FIXTURES / "sample_aegisvault.toml",
                tk_mod=tk,
                ttk_mod=ttk,
                filedialog_mod=filedialog,
                messagebox_mod=messagebox,
            )
            self.assertIsNotNone(app._header_logo_img)
            self.assertEqual(len(app.config.targets), 4)

            # Edit threshold in tab 1 and apply
            app.var_warn_age.set("36")
            self.assertTrue(app._apply_general_tab())
            self.assertEqual(app.config.thresholds.warn_age_hours, 36.0)

            # Add and remove a target in tab 2
            app._on_add_target()
            self.assertEqual(len(app.config.targets), 5)
            app._on_remove_target()
            self.assertEqual(len(app.config.targets), 4)

            # Run audit directly in UI
            app._on_run_audit()
            self.assertIsNotNone(app.last_report)
            self.assertEqual(app.last_report.targets_audited, 4)
            self.assertGreater(len(app.last_report.findings), 0)
        finally:
            root.destroy()


if __name__ == "__main__":
    unittest.main()
