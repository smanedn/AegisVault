"""Tests for zero-dependency notification dispatcher (HTTP webhooks & SMTP)."""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from aegisvault.cli import main as cli_main
from aegisvault.config import load_config
from aegisvault.engine import run_audit
from aegisvault.models import AuditDrift, NotificationConfig, Severity
from aegisvault.notifications import dispatch_notifications, should_notify

FIXTURES = Path(__file__).parent / "fixtures"
NOW = datetime(2026, 12, 13, 15, 0, 0, tzinfo=timezone.utc)


class _FakeHTTPResp:
    def __init__(self, status: int = 200, body: str = "ok") -> None:
        self.status = status
        self._body = body.encode("utf-8")

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> "_FakeHTTPResp":
        return self

    def __exit__(self, *args: object) -> None:
        return None


class TestNotifications(unittest.TestCase):
    def setUp(self) -> None:
        cfg = load_config(FIXTURES / "sample_aegisvault.toml")
        cfg.ledger_path = str(FIXTURES / "__nonexistent_ledger__.json")
        self.report = run_audit(cfg, target_ids=["app-restic"], now=NOW, compare_history=False)

    def test_trigger_policies(self) -> None:
        # Clean report with no findings
        clean_report = run_audit(load_config(FIXTURES / "sample_aegisvault.toml"), target_ids=["app-restic"], now=NOW, compare_history=False)
        clean_report.findings = []
        clean_report.severity_counts = {s.value: 0 for s in Severity}

        ch_fail = NotificationConfig(id="c1", type="discord", on="failure", min_severity=Severity.HIGH)
        self.assertTrue(should_notify(ch_fail, self.report)[0])
        self.assertFalse(should_notify(ch_fail, clean_report)[0])

        ch_reg = NotificationConfig(id="c2", type="slack", on="regression")
        self.assertFalse(should_notify(ch_reg, clean_report)[0])
        clean_report.drift = AuditDrift(
            previous_run_at="2026-12-12T00:00:00Z",
            previous_score=100,
            score_delta=-10,
            previous_grade="A",
            regressed=True,
        )
        self.assertTrue(should_notify(ch_reg, clean_report)[0])

        ch_res = NotificationConfig(id="c3", type="ntfy", on="resolved")
        clean_report.drift.regressed = False
        clean_report.drift.resolved_findings = [{"rule_id": "AV-RST-001"}]
        self.assertTrue(should_notify(ch_res, clean_report)[0])

    def test_all_http_channels_dry_run_and_mocked_send(self) -> None:
        os.environ["TEST_DISCORD_URL"] = "https://discord.example/api/webhooks/1/abc"
        os.environ["TEST_SLACK_URL"] = "https://hooks.slack.example/services/T/B/X"
        os.environ["TEST_GOTIFY_TOK"] = "gotify-secret"
        os.environ["TEST_TG_TOK"] = "123:tg-tok"
        os.environ["TEST_WH_SECRET"] = "hmac-secret-key"
        try:
            channels = [
                NotificationConfig(id="ch-discord", type="discord", on="always", options={"url_env": "TEST_DISCORD_URL"}),
                NotificationConfig(id="ch-slack", type="slack", on="always", options={"url_env": "TEST_SLACK_URL"}),
                NotificationConfig(id="ch-ntfy", type="ntfy", on="always", options={"server": "https://ntfy.example", "topic": "backups"}),
                NotificationConfig(id="ch-gotify", type="gotify", on="always", options={"server": "https://gotify.example", "token_env": "TEST_GOTIFY_TOK"}),
                NotificationConfig(id="ch-tg", type="telegram", on="always", options={"token_env": "TEST_TG_TOK", "chat_id": "-100999"}),
                NotificationConfig(id="ch-wh", type="webhook", on="always", options={"url": "https://wh.example/hook", "secret_env": "TEST_WH_SECRET"}),
            ]

            # Dry run makes zero HTTP calls
            with mock.patch("aegisvault.notifications.urllib.request.urlopen") as m_open:
                dry_res = dispatch_notifications(channels, self.report, dry_run=True)
            m_open.assert_not_called()
            self.assertEqual(len(dry_res), 6)
            self.assertTrue(all(r.triggered and r.dry_run and not r.sent for r in dry_res))

            # Live dispatch with mocked urlopen + verify HMAC signature on webhook
            captured_reqs: list[object] = []

            def _fake_urlopen(req, timeout=15, context=None):  # type: ignore[no-untyped-def]
                captured_reqs.append(req)
                return _FakeHTTPResp(204)

            with mock.patch("aegisvault.notifications.urllib.request.urlopen", side_effect=_fake_urlopen):
                live_res = dispatch_notifications(channels, self.report, dry_run=False)

            self.assertTrue(all(r.sent and r.status_code == 204 for r in live_res))
            wh_req = captured_reqs[-1]
            sig_hdr = wh_req.get_header("X-aegisvault-signature")
            self.assertTrue(sig_hdr.startswith("sha256="))
            expected_sig = hmac.new(
                b"hmac-secret-key",
                json.dumps(live_res[-1].payload, separators=(",", ":"), sort_keys=True).encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            self.assertEqual(sig_hdr, f"sha256={expected_sig}")
        finally:
            for k in ("TEST_DISCORD_URL", "TEST_SLACK_URL", "TEST_GOTIFY_TOK", "TEST_TG_TOK", "TEST_WH_SECRET"):
                os.environ.pop(k, None)

    def test_smtp_dry_run_and_mocked_delivery(self) -> None:
        ch = NotificationConfig(
            id="ops-mail",
            type="smtp",
            on="always",
            options={
                "host": "smtp.example.com",
                "port": 587,
                "from_addr": "aegisvault@example.com",
                "to_addrs": ["ops@example.com"],
                "starttls": True,
            },
        )
        dry = dispatch_notifications([ch], self.report, dry_run=True)
        self.assertTrue(dry[0].triggered and dry[0].dry_run and not dry[0].sent)

        with mock.patch("aegisvault.notifications.smtplib.SMTP") as m_smtp:
            res = dispatch_notifications([ch], self.report, dry_run=False)
        self.assertTrue(res[0].sent)
        m_smtp.return_value.__enter__.return_value.send_message.assert_called_once()

    def test_cli_notify_test_dry_run(self) -> None:
        out = io.StringIO()
        with redirect_stdout(out):
            code = cli_main([
                "notify-test",
                "--config",
                str(FIXTURES / "sample_aegisvault.toml"),
                "--dry-run",
                "--format",
                "json",
            ])
        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["results"], [])


if __name__ == "__main__":
    unittest.main()
